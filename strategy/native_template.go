package strategy

import (
	"fmt"
	"slices"
	"unsafe"

	"github.com/MalenkiySolovey/solovey-host/network/intent"
)

type nativeDraft struct {
	Profile
	l7, inRange, outRange    string
	payload, circularPayload Payload
	payloadPending           bool
	outRangePending          bool
	seen                     map[string]bool
	actionOrder              []NativeActionRef
	template                 bool
	skipped                  bool
	named                    bool
	familySet                bool
	importedCircular         bool
	listRefs                 NativeListRefs
	declaredListRefs         NativeListRefs
}

var errTemplateCircular = fmt.Errorf("%w: imported Circular must keep its complete return-path action sequence together", ErrInvalidStrategy)

var errTemplateBuiltin = fmt.Errorf("%w: two built-in action sequences cannot share this typed profile; use separate profiles with distinct match scopes", ErrInvalidStrategy)

func (d *nativeDraft) addFamily(family AddressFamily) {
	if !d.familySet {
		d.Family = family
	} else if d.Family != family {
		d.Family = ""
	}
	d.familySet = true
}

// The engine appends imported port terms, retaining the union of their nonzero intervals.
func (d *nativeDraft) addPortFilters(protocol intent.PacketProtocol, ports []intent.PortInterval) {
	if len(ports) == 0 {
		return
	}
	switch {
	case d.Protocol == "":
		d.Protocol, d.PortRanges = protocol, ports
	case d.Protocol == protocol:
		d.PortRanges, _ = intent.CanonicalPortIntervals(nil, slices.Concat(d.PortRanges, ports)...)
	case protocol == intent.PacketProtocolTCP:
		d.Protocol, d.PortRanges, d.UDPRanges = protocol, ports, d.PortRanges
	default:
		d.UDPRanges, _ = intent.CanonicalPortIntervals(nil, slices.Concat(d.UDPRanges, ports)...)
	}
}

// Pinned nfqws2 dp_copy copies set scalar filters and appends collections.
// Its action list contains snapshots, not the destination's parser state.
func (d *nativeDraft) importTemplate(from nativeDraft, remaining *int) error {
	if from.hasAction() {
		if err := d.importTemplateActions(from, remaining); err != nil {
			return err
		}
	}
	d.addPortFilters(from.Protocol, from.PortRanges)
	d.addPortFilters(intent.PacketProtocolUDP, from.UDPRanges)
	if from.familySet {
		d.addFamily(from.Family)
	}
	if from.l7 != "" {
		d.l7 = from.l7
	}
	var err error
	d.Lists, err = mergeTemplateLists(d.Lists, from.Lists)
	if err != nil {
		return err
	}
	d.listRefs.merge(from.listRefs)
	return nil
}

func (d *nativeDraft) importTemplateActions(from nativeDraft, remaining *int) error {
	switch {
	case from.Circular != nil:
		if d.hasAction() || d.payloadPending || d.inRange != "" || d.outRangePending {
			return errTemplateCircular
		}
	case d.Circular != nil:
		return errTemplateCircular
	case d.hasNonManagedAction() && from.hasNonManagedAction():
		if len(d.HTTPActions) == 0 || len(from.HTTPActions) == 0 {
			return errTemplateBuiltin
		}
		if !validHTTPActions(slices.Concat(d.HTTPActions, from.HTTPActions)) {
			return fmt.Errorf("%w: imported HTTP transforms must occupy distinct action slots", ErrInvalidStrategy)
		}
	}
	// Nested templates can duplicate callbacks far faster than the source
	// grows. Charge copied records to the existing expansion workspace
	// before allocating. Argument and payload strings are shared by the copy.
	bytes := len(from.actionOrder)*int(unsafe.Sizeof(NativeActionRef{})) +
		(len(from.LuaActions)+len(from.TCPWindowActions))*int(unsafe.Sizeof(LuaAction{})) + len(from.HTTPActions)*int(unsafe.Sizeof(HTTPAction{}))
	if bytes > *remaining {
		return fmt.Errorf("%w: imported action snapshots need %d bytes with %d bytes left in the preset expansion workspace", ErrInvalidStrategy, bytes, *remaining)
	}
	*remaining -= bytes

	if from.hasNonManagedAction() {
		d.SplitAt, d.QUICRepeats, d.QUICBlobRef, d.Pass = from.SplitAt, from.QUICRepeats, from.QUICBlobRef, from.Pass
		d.Payload, d.OutRange = from.Payload, from.OutRange
		d.Circular, d.circularPayload = from.Circular, from.circularPayload
		d.importedCircular = from.Circular != nil
	}
	httpStart, luaStart := len(d.HTTPActions), len(d.LuaActions)
	d.HTTPActions = append(d.HTTPActions, from.HTTPActions...)
	d.LuaActions = append(d.LuaActions, from.LuaActions...)
	windowStart := len(d.TCPWindowActions)
	d.TCPWindowActions = append(d.TCPWindowActions, from.TCPWindowActions...)
	for _, ref := range from.actionOrder {
		switch ref.Kind {
		case nativeActionHTTP:
			ref.Index += httpStart
		case nativeActionManaged:
			ref.Index += luaStart
		case nativeActionTCPWindow:
			ref.Index += windowStart
		}
		d.actionOrder = append(d.actionOrder, ref)
	}
	return nil
}

func mergeTemplateLists(current, inherited *NativeLists) (*NativeLists, error) {
	if inherited == nil {
		return current, nil
	}
	if current == nil || current == inherited {
		return inherited, nil
	}
	return (NativeLists{
		HostList:        slices.Concat(current.HostList, inherited.HostList),
		HostListExclude: slices.Concat(current.HostListExclude, inherited.HostListExclude),
		IPSet:           slices.Concat(current.IPSet, inherited.IPSet),
		IPSetExclude:    slices.Concat(current.IPSetExclude, inherited.IPSetExclude),
	}).seal()
}
