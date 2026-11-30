package strategy

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestNativePresetMultipleFilesPreserveIndependentListOwners(t *testing.T) {
	const source = "--template=base --ipset=lists/first.txt --ipset=lists/second.txt\n" +
		"--new=active --filter-tcp=443 --import=base --ipset=lists/third.txt --ipset=lists/fourth.txt " +
		"--ipset-exclude=lists/local.txt --ipset-exclude=lists/vpn.txt\n" +
		"--new=paused --skip --filter-tcp=80 --ipset=lists/paused-a.txt --ipset=lists/paused-b.txt\n"
	input := PresetInput{Format: "zip", Content: presetZIP(t, []zipSource{
		{name: "strategy.txt", contents: source},
		{name: "lists/first.txt", contents: "192.0.2.0/24\n"},
		{name: "lists/second.txt", contents: "198.51.100.0/24\n"},
		{name: "lists/third.txt", contents: "203.0.113.0/24\n"},
		{name: "lists/fourth.txt", contents: "2001:db8:1::/48\n"},
		{name: "lists/local.txt", contents: "192.0.2.128/25\n"},
		{name: "lists/vpn.txt", contents: "2001:db8:1:1::/64\n"},
		{name: "lists/paused-a.txt", contents: "2001:db8:2::/48\n"},
		{name: "lists/paused-b.txt", contents: "2001:db8:3::/48\n"},
	})}
	candidate, preview, err := emptyPresetCatalog().PreparePreset("mixed", input)
	if err != nil || preview.Record == nil || len(preview.Dependencies) != 8 {
		t.Fatalf("native import did not resolve each file: %+v, %v", preview, err)
	}
	record := *preview.Record
	if len(record.Definition.Profiles) != 1 {
		t.Fatalf("expected one active profile, got %+v", record.Definition.Profiles)
	}
	lists := record.Definition.Profiles[0].Lists
	if lists == nil || !slices.Equal(lists.IPSet, []string{"192.0.2.0/24", "198.51.100.0/24", "2001:db8:1::/48", "203.0.113.0/24"}) ||
		!slices.Equal(lists.IPSetExclude, []string{"192.0.2.128/25", "2001:db8:1:1::/64"}) {
		t.Fatalf("profile lost included or excluded entries: %+v", lists)
	}
	if !slices.Equal(record.ListRefs[templateListPrefix+"base"].IPSet.ids(), []string{"first", "second"}) ||
		!slices.Equal(record.ListRefs["active"].IPSet.ids(), []string{"third", "fourth"}) ||
		!slices.Equal(record.ListRefs["paused"].IPSet.ids(), []string{"paused-a", "paused-b"}) {
		t.Fatalf("independent references were lost: %+v", record.ListRefs)
	}
	updated, err := candidate.WithNamedList("second", &NamedList{Kind: IPSetKind, Entries: []string{"198.51.100.0/25"}})
	if err != nil || updated.Records["mixed"].Definition.Revision == record.Definition.Revision ||
		!slices.Contains(updated.Records["mixed"].Definition.Profiles[0].Lists.IPSet, "198.51.100.0/25") {
		t.Fatalf("editing the second template source did not reseal the active definition: %v", err)
	}
	excluded, err := updated.WithNamedList("vpn", &NamedList{Kind: IPSetKind, Entries: []string{"2001:db8:1:2::/64"}})
	if err != nil || !slices.Contains(excluded.Records["mixed"].Definition.Profiles[0].Lists.IPSetExclude, "2001:db8:1:2::/64") {
		t.Fatalf("editing the second exclusion did not reseal the active definition: %v", err)
	}
	if _, err := excluded.WithNamedList("paused-b", nil); err == nil {
		t.Fatal("inactive strategy lost the second managed reference")
	}
	archive, err := excluded.ExportPackage("mixed")
	if err != nil {
		t.Fatal(err)
	}
	restored, review, err := emptyPresetCatalog().PreparePreset("mixed", PresetInput{Format: "zip", Content: archive})
	if err != nil || review.Record == nil || restored.Revision() != excluded.Revision() {
		t.Fatalf("compact round trip changed the catalog revision: %+v, %v", review.Issues, err)
	}
}

func TestNativeListReferencePreservesScalarAndValidatesArrays(t *testing.T) {
	for _, source := range []string{`{"ipSet":"legacy"}`, `{"ipSet":["first","second"]}`} {
		var refs NativeListRefs
		if err := json.Unmarshal([]byte(source), &refs); err != nil {
			t.Fatal(err)
		}
		got, err := json.Marshal(refs)
		if err != nil || string(got) != source {
			t.Fatalf("unexpected reference JSON %s: %v", got, err)
		}
	}
	for _, source := range []string{`{"ipSet":"first,second"}`, `{"ipSet":["first","../external"]}`, `{"ipSet":["first",null]}`} {
		var refs NativeListRefs
		if err := json.Unmarshal([]byte(source), &refs); err == nil {
			t.Fatalf("invalid native list references were accepted: %s", source)
		}
	}
}
