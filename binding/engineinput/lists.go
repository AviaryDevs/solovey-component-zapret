package engineinput

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"

	"github.com/AviaryDevs/solovey-component-zapret/strategy"
)

// PackedList carries data for a selected profile, not a filename. Lines
// preserves the count needed to reserve space for decoded entries.
type PackedList struct {
	Bytes int    `json:"bytes"`
	Lines int    `json:"lines"`
	Gzip  []byte `json:"gzip"`
}

// PackDefinitions changes only the broker projection. Neither the editor,
// stored definitions, export format nor strategy digests use this codec.
func PackDefinitions(definitions map[string]json.RawMessage) (map[string]json.RawMessage, error) {
	packedDefinitions := maps.Clone(definitions)
	for id, raw := range definitions {
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
			return nil, errors.New("invalid selected Zapret definition")
		}
		var profiles []map[string]json.RawMessage
		if err := json.Unmarshal(doc["profiles"], &profiles); err != nil {
			return nil, errors.New("invalid selected Zapret profiles")
		}
		changed := false
		for _, profile := range profiles {
			if profile["packedLists"] != nil {
				return nil, errors.New("stored Zapret profiles cannot contain broker list input")
			}
			lists := profile["lists"]
			if lists == nil || bytes.Equal(lists, []byte("null")) {
				continue
			}
			var values map[string][]string
			if err := json.Unmarshal(lists, &values); err != nil {
				return nil, errors.New("invalid selected Zapret lists")
			}
			packed := make(map[string]PackedList, len(values))
			for kind, entries := range values {
				if len(entries) == 0 {
					continue
				}
				value, err := packList(entries)
				if err != nil {
					return nil, err
				}
				packed[kind] = value
			}
			payload, err := json.Marshal(packed)
			if err != nil {
				return nil, err
			}
			delete(profile, "lists")
			profile["packedLists"] = payload
			changed = true
		}
		if !changed {
			continue
		}
		encoded, err := json.Marshal(profiles)
		if err != nil {
			return nil, err
		}
		doc["profiles"] = encoded
		packedDefinitions[id], err = json.Marshal(doc)
		if err != nil {
			return nil, err
		}
	}
	return packedDefinitions, nil
}

func packList(entries []string) (PackedList, error) {
	var out bytes.Buffer
	writer, err := gzip.NewWriterLevel(&out, gzip.BestSpeed)
	if err != nil {
		return PackedList{}, err
	}
	defer writer.Close()
	value := PackedList{Lines: len(entries)}
	for _, entry := range entries {
		if entry == "" || strings.ContainsAny(entry, "\x00\r\n") {
			return PackedList{}, errors.New("invalid line in a selected Zapret list")
		}
		if _, err := io.WriteString(writer, entry); err != nil {
			return PackedList{}, err
		}
		if _, err := writer.Write([]byte{'\n'}); err != nil {
			return PackedList{}, err
		}
		value.Bytes += len(entry) + 1
	}
	if err := writer.Close(); err != nil {
		return PackedList{}, err
	}
	value.Gzip = out.Bytes()
	return value, nil
}

// Expand runs only after the authenticated broker has reserved workspace.
// Refuse a shorter/longer stream, bad CRC, concatenated stream, or false count.
func (p PackedList) Expand(reserve func(bytes, lines int) error) ([]string, error) {
	if p.Bytes <= 0 || uint64(p.Bytes) >= 1<<63-1 || p.Lines <= 0 || p.Lines > p.Bytes/2 || len(p.Gzip) == 0 || reserve == nil {
		return nil, errors.New("invalid selected Zapret list envelope")
	}
	if err := reserve(p.Bytes, p.Lines); err != nil {
		return nil, err
	}
	input := bytes.NewReader(p.Gzip)
	reader, err := gzip.NewReader(input)
	if err != nil {
		return nil, fmt.Errorf("invalid selected Zapret list stream: %w", err)
	}
	defer reader.Close()
	reader.Multistream(false)
	data, err := io.ReadAll(io.LimitReader(reader, int64(p.Bytes)+1))
	if err != nil || len(data) != p.Bytes || input.Len() != 0 || data[len(data)-1] != '\n' ||
		bytes.Count(data, []byte{'\n'}) != p.Lines || bytes.ContainsAny(data, "\x00\r") {
		return nil, errors.New("selected Zapret list stream does not match its declared content")
	}
	return strings.Split(string(data[:len(data)-1]), "\n"), nil
}

// DecodeStrategy reconstructs the selected profile and its reserved lists.
// decode must enforce the caller's strict, bounded broker payload contract.
func DecodeStrategy(raw json.RawMessage, decode func(json.RawMessage, any) error, reserve func(bytes, lines int) error) (strategy.Strategy, error) {
	var wire struct {
		strategy.Strategy
		Profiles []struct {
			strategy.Profile
			Packed *struct {
				HostList        *PackedList `json:"hostList,omitempty"`
				HostListExclude *PackedList `json:"hostListExclude,omitempty"`
				IPSet           *PackedList `json:"ipSet,omitempty"`
				IPSetExclude    *PackedList `json:"ipSetExclude,omitempty"`
			} `json:"packedLists,omitempty"`
		} `json:"profiles"`
	}
	if err := decode(raw, &wire); err != nil {
		return strategy.Strategy{}, err
	}
	wire.Strategy.Profiles = make([]strategy.Profile, 0, len(wire.Profiles))
	for _, profile := range wire.Profiles {
		value := profile.Profile
		if profile.Packed != nil {
			if value.Lists != nil {
				return strategy.Strategy{}, errors.New("ambiguous installed Zapret list input")
			}
			lists := new(strategy.NativeLists)
			for i, input := range [...]*PackedList{
				profile.Packed.HostList, profile.Packed.HostListExclude, profile.Packed.IPSet, profile.Packed.IPSetExclude,
			} {
				if input == nil {
					continue
				}
				entries, err := input.Expand(reserve)
				if err != nil {
					return strategy.Strategy{}, err
				}
				*([4]*[]string{&lists.HostList, &lists.HostListExclude, &lists.IPSet, &lists.IPSetExclude})[i] = entries
			}
			value.Lists = lists
		}
		wire.Strategy.Profiles = append(wire.Strategy.Profiles, value)
	}
	return wire.Strategy, nil
}
