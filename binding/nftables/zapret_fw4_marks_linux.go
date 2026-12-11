//go:build linux && !minimal

package nftables

import (
	"context"
	"encoding/binary"
	"errors"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// VerifyZapretFW4Marks reads the installed firewall's rules. Inspect the
// whole fw4 table because a jump or verdict map can reach regular chains. The managed socket
// mark cannot serve as an input to the independent firewall policy.
// Cache the result only for an unchanged kernel ruleset generation.
func VerifyZapretFW4Marks(ctx context.Context, previous uint32) (uint32, error) {
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	deadline := time.Now().Add(time.Second)
	if until, ok := ctx.Deadline(); ok && until.Before(deadline) {
		deadline = until
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return 0, err
	}
	generation, err := zapretNFTGeneration(conn)
	if err != nil {
		return 0, err
	}
	if previous != 0 && generation == previous {
		return generation, ctx.Err()
	}
	request, err := zapretNFTMessage(unix.NFT_MSG_GETRULE, netlink.Dump,
		netlink.Attribute{Type: unix.NFTA_RULE_TABLE, Data: []byte("fw4\x00")})
	if err != nil {
		return 0, err
	}
	rows, err := conn.Execute(request)
	if err != nil {
		return 0, err
	}
	for _, row := range rows {
		if err := verifyZapretFW4MarkRule(row); err != nil {
			return 0, err
		}
	}
	end, err := zapretNFTGeneration(conn)
	if err != nil {
		return 0, err
	}
	if end != generation {
		return 0, errors.New("firewall rules changed during mark verification")
	}
	return generation, ctx.Err()
}

func verifyZapretFW4MarkRule(row netlink.Message) error {
	rule, err := zapretNFTAttributes(row, unix.NFT_MSG_NEWRULE, unix.NFPROTO_INET)
	if err != nil {
		return err
	}
	var table string
	for rule.Next() {
		switch rule.Type() {
		case unix.NFTA_RULE_TABLE:
			table = rule.String()
		case unix.NFTA_RULE_EXPRESSIONS:
			rule.Do(verifyZapretFW4MarkExpressions)
		}
	}
	if table != "fw4" {
		return errors.New("unexpected firewall table in the mark inventory")
	}
	return rule.Err()
}

func verifyZapretFW4MarkExpressions(data []byte) error {
	list, err := netlink.NewAttributeDecoder(data)
	if err != nil {
		return err
	}
	for list.Next() {
		if list.Type() != unix.NFTA_LIST_ELEM {
			return errors.New("unexpected firewall rule expression")
		}
		list.Do(verifyZapretFW4MarkExpression)
	}
	return list.Err()
}

func verifyZapretFW4MarkExpression(data []byte) error {
	entry, err := netlink.NewAttributeDecoder(data)
	if err != nil {
		return err
	}
	var name string
	var attributes []byte
	for entry.Next() {
		switch entry.Type() {
		case unix.NFTA_EXPR_NAME:
			name = entry.String()
		case unix.NFTA_EXPR_DATA:
			attributes = entry.Bytes()
		}
	}
	if err := entry.Err(); err != nil {
		return err
	}
	switch name {
	case "meta":
		attrs, err := netlink.NewAttributeDecoder(attributes)
		if err != nil {
			return err
		}
		attrs.ByteOrder = binary.BigEndian
		var packetMark bool
		for attrs.Next() {
			switch attrs.Type() {
			case unix.NFTA_META_KEY:
				packetMark = attrs.Uint32() == unix.NFT_META_MARK
			}
		}
		if packetMark {
			return errors.New("stock firewall rules use packet marks that may conflict with the Zapret path")
		}
		return attrs.Err()
	case "bitwise", "byteorder", "cmp", "connlimit", "counter", "ct", "exthdr", "fib", "flow_offload", "fullcone", "hash", "immediate", "limit", "log", "lookup", "masq", "nat", "notrack", "numgen", "objref", "osf", "payload", "quota", "range", "redir", "reject", "rt", "socket", "synproxy", "tproxy", "xfrm":
		return nil
	default:
		return errors.New("stock firewall has a rule expression whose packet mark effects cannot be verified")
	}
}
