package strategy

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/MalenkiySolovey/solovey-host/network/intent"
)

const referenceRaw = "--filter-udp=443 --filter-l7=quic --payload=quic_initial --lua-desync=fake:blob=asset_fixture:repeats=1"

func TestNativeBlobLifecycle(t *testing.T) {
	c := Catalog{Schema: CatalogSchema, Records: map[string]Record{}}
	data := "40ABff"
	c, err := c.WithNamedBlob("fixture", &data)
	if err != nil {
		t.Fatal(err)
	}
	raw := referenceRaw
	a, err := c.SealDraft(Draft{ID: "fixture-a", Name: "A", Raw: &raw})
	if err != nil || a.Definition.BlobData["fixture"] != "40abff" || a.Definition.HandlesQUIC(IPv4, 443) {
		t.Fatalf("raw reference = %+v, err = %v", a, err)
	}
	b, err := c.SealDraft(Draft{ID: "fixture-b", Name: "B", Profiles: []Profile{
		{ID: "quic", Protocol: intent.PacketProtocolUDP, Ports: []uint16{443}, Payload: QUICInitial, QUICRepeats: 1, QUICBlobRef: "fixture"},
	}})
	if err != nil || !strings.Contains(b.Raw, "blob=asset_fixture:repeats=1") || strings.Contains(b.Raw, "40abff") {
		t.Fatalf("visual reference = %+v, err = %v", b, err)
	}
	c.Records[a.Definition.ID] = a
	c.Records[b.Definition.ID] = b
	if _, err := c.WithNamedBlob("fixture", nil); err == nil {
		t.Fatal("deleted a referenced blob")
	}
	changed := "407f00"
	next, err := c.WithNamedBlob("fixture", &changed)
	if err != nil {
		t.Fatal(err)
	}
	for id, old := range c.Records {
		updated := next.Records[id]
		if old.Definition.Revision == updated.Definition.Revision || old.Raw != updated.Raw ||
			old.Definition.BlobData["fixture"] != "40abff" || updated.Definition.BlobData["fixture"] != changed {
			t.Fatalf("bad reseal for %s", id)
		}
	}
	transfer, err := next.Export(a.Definition.ID)
	if err != nil || transfer.BlobAssets["fixture"] != changed || len(transfer.Blobs) != 0 {
		t.Fatalf("export lost provenance: %+v, %v", transfer, err)
	}
	if _, err := c.WithTransfer("fixture-copy", transfer); err == nil {
		t.Fatal("import silently replaced a local blob")
	}
	copy, err := next.WithTransfer("fixture-copy", transfer)
	if err != nil || copy.Records["fixture-copy"].Definition.BlobData["fixture"] != changed {
		t.Fatalf("import failed: %v", err)
	}
	transfer.BlobAssets["fixture"] = "406600"
	if _, err := transfer.Import(); err == nil || next.BlobAssets["fixture"] != changed {
		t.Fatal("changed transfer data was accepted or aliased the catalog")
	}
}

func TestNativeBlobArgumentIsolation(t *testing.T) {
	seal := func(id, data string) Strategy {
		t.Helper()
		c := Catalog{BlobAssets: map[string]string{"fixture": data}}
		raw := referenceRaw
		record, err := c.SealDraft(Draft{ID: id, Name: id, Raw: &raw})
		if err != nil {
			t.Fatal(err)
		}
		return record.Definition
	}
	a, b := seal("a", "400102"), seal("b", "400304")
	argv, err := CompileBindings("/engine", 42, 0x40000000, []MarkedStrategy{{a, 0x10000}, {b, 0x20000}, {a, 0x30000}})
	if err != nil {
		t.Fatal(err)
	}
	var blobs, actions []string
	for _, arg := range argv {
		switch {
		case strings.HasPrefix(arg, "--blob="):
			blobs = append(blobs, arg)
		case strings.HasPrefix(arg, "--lua-desync="):
			actions = append(actions, arg)
		}
	}
	if !slices.Equal(blobs, []string{"--blob=solovey_blob_1:0x400102", "--blob=solovey_blob_2:0x400304"}) ||
		!slices.Equal(actions, []string{"--lua-desync=fake:blob=solovey_blob_1:repeats=1", "--lua-desync=fake:blob=solovey_blob_2:repeats=1", "--lua-desync=fake:blob=solovey_blob_1:repeats=1"}) {
		t.Fatalf("wrong engine asset isolation: %v, %v", blobs, actions)
	}
	a.BlobData["fixture"] = "400099"
	if _, err := a.Verified(); err == nil {
		t.Fatal("accepted a changed blob under a stale runtime revision")
	}
}

func TestManagedLuaUsesOnlyReferencedBlobAssets(t *testing.T) {
	library := LuaDraft{Origin: "administrator", Source: "function inspect() return VERDICT_PASS end"}
	ref := LuaReference{ID: "fixture", Revision: library.Revision()}
	c := Catalog{Schema: CatalogSchema, Records: map[string]Record{}, LuaDrafts: map[string]LuaDraft{"fixture": library},
		BlobAssets: map[string]string{"used": "6162", "idle": "b1ff"}}
	const active = "--filter-tcp=443 --lua-desync=inspect:fake_blob=asset_used"
	const paused = "\n--new=paused --skip --filter-tcp=8443 --lua-desync=inspect:fake_blob=asset_idle"
	raw := active + paused
	record, err := c.SealDraft(Draft{ID: "fixture", Name: "Fixture", Raw: &raw, ManagedLua: []LuaReference{ref}})
	if err != nil || len(record.Definition.BlobData) != 1 || record.Definition.BlobData["used"] != "6162" {
		t.Fatalf("managed blob definition = %v, %v", record.Definition.BlobData, err)
	}
	activeOnly, err := c.SealDraft(Draft{ID: "fixture", Name: "Fixture", Raw: new(active), ManagedLua: []LuaReference{ref}})
	if err != nil || activeOnly.Definition.Revision != record.Definition.Revision || record.Raw != raw {
		t.Fatalf("skipped profile changed the active revision or lost its source: %v", err)
	}
	modules, err := c.SelectedLua([]LuaReference{ref})
	if err != nil {
		t.Fatal(err)
	}
	args, _, program, err := CompileManagedBindings("/engine", "/run/managed.lua", 42, 0x40000000,
		[]MarkedStrategy{{record.Definition, 0x10000}}, [][]LuaModule{modules}, false, false)
	if err != nil || !slices.Contains(args, "--lua-desync=solovey_managed_0_0:fake_blob=asset_used") ||
		!strings.Contains(program, `env["asset_used"] = assert(parse_hex("6162"))`) || strings.Contains(program, `env["asset_idle"]`) ||
		strings.Contains(strings.Join(args, " "), "--blob=") {
		t.Fatalf("selected blob alias was not kept inside its Lua environment: %v, %v", args, err)
	}
	c.Records[record.Definition.ID] = record
	updatedIdle := "cafe"
	nextIdle, err := c.WithNamedBlob("idle", &updatedIdle)
	if err != nil || nextIdle.Records[record.Definition.ID].Definition.Revision != record.Definition.Revision {
		t.Fatalf("editing a paused asset changed the active revision: %v", err)
	}
	enabled := strings.Replace(raw, " --skip", "", 1)
	resumed, err := nextIdle.SealDraft(Draft{ID: "fixture", Name: "Fixture", Raw: &enabled, ManagedLua: []LuaReference{ref}})
	if err != nil || len(resumed.Definition.BlobData) != 2 || resumed.Definition.BlobData["idle"] != updatedIdle {
		t.Fatalf("enabling the profile did not resolve its current asset: %v, %v", resumed.Definition.BlobData, err)
	}
	changed := "6364"
	next, err := c.WithNamedBlob("used", &changed)
	if err != nil || next.Records[record.Definition.ID].Definition.Revision == record.Definition.Revision || next.Records[record.Definition.ID].Raw != raw {
		t.Fatalf("editing a selected asset did not reseal the strategy: %v", err)
	}
	if _, err := c.WithNamedBlob("used", nil); err == nil {
		t.Fatal("deleted a managed Lua dependency")
	}
}

func TestManagedLuaPreservesExistingAssetLikeArgument(t *testing.T) {
	library := LuaDraft{Origin: "administrator", Source: `asset_local = "fixture"; function inspect() return VERDICT_PASS end`}
	ref := LuaReference{ID: "fixture", Revision: library.Revision()}
	c := emptyPresetCatalog()
	c.LuaDrafts = map[string]LuaDraft{"fixture": library}
	const raw = "--filter-tcp=443 --lua-desync=inspect:pattern=asset_local"
	strategy, err := c.SealDraft(Draft{ID: "fixture", Name: "Fixture", Raw: new(raw), ManagedLua: []LuaReference{ref}})
	if err != nil || len(strategy.Definition.BlobData) != 0 {
		t.Fatalf("ordinary Lua argument was interpreted as a required catalog asset: %v", err)
	}
	c.Records[strategy.Definition.ID] = strategy
	const data = "abcd"
	next, err := c.WithNamedBlob("local", new(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := next.Validate(); err != nil || next.Records["fixture"].Definition.Revision != strategy.Definition.Revision {
		t.Fatalf("an unrelated catalog asset invalidated a saved Lua strategy: %v", err)
	}
	saved, err := next.SealDraft(Draft{ID: "fixture", Name: "Renamed fixture", Raw: new(raw), ManagedLua: []LuaReference{ref}})
	if err != nil || saved.Definition.Revision != strategy.Definition.Revision {
		t.Fatalf("saving unchanged options selected a same-name catalog asset: %v", err)
	}
	modules, err := next.SelectedLua(saved.Definition.ManagedLua)
	if err != nil {
		t.Fatal(err)
	}
	args, _, program, err := CompileManagedBindings("/engine", "/run/managed.lua", 42, 0x40000000,
		[]MarkedStrategy{{saved.Definition, 0x10000}}, [][]LuaModule{modules}, false, false)
	if err != nil || !slices.Contains(args, "--lua-desync=solovey_managed_0_0:pattern=asset_local") ||
		strings.Contains(program, `env["asset_local"]`) {
		t.Fatalf("the script-owned argument was not passed through: %v", err)
	}
	transfer, err := c.Export("fixture")
	if err != nil {
		t.Fatal(err)
	}
	imported, err := next.WithTransfer("copy", transfer)
	if err != nil || len(imported.Records["copy"].Definition.BlobData) != 0 {
		t.Fatalf("import silently selected a same-name catalog asset: %v", err)
	}
}

func TestNativeBlobRejectsUnsafeInput(t *testing.T) {
	c := Catalog{Schema: CatalogSchema, Records: map[string]Record{}}
	for _, data := range []string{"", "0x41", "A", "@/etc/passwd", "41 42", strings.Repeat("ab", MaxNativeBlobBytes+1)} {
		if _, err := c.WithNamedBlob("fixture", &data); err == nil {
			t.Errorf("accepted noncanonical or oversized blob (%d characters)", len(data))
		}
	}
	for _, raw := range []string{referenceRaw, referenceRaw + " --blob=asset_fixture:@/etc/passwd", strings.Replace(referenceRaw, "asset_fixture", "asset_../fixture", 1)} {
		if _, err := c.SealDraft(Draft{ID: "fixture", Name: "Fixture", Raw: &raw}); err == nil {
			t.Errorf("accepted unresolved reference or file input: %q", raw)
		}
	}
	c.BlobAssets = map[string]string{"fixture": strings.Repeat("ab", MaxNativeBlobBytes), "another": "00"}
	raw := referenceRaw + " --new " + strings.Replace(referenceRaw, "asset_fixture", "asset_another", 1)
	r, err := c.SealDraft(Draft{ID: "fixture", Name: "Fixture", Raw: &raw})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(r.Definition)
	if err != nil || len(encoded) == 0 {
		t.Fatalf("two bounded blobs did not seal: length=%d err=%v", len(encoded), err)
	}
}

func namedBlobBudgetFixture(count, bytesPerBlob int) (Catalog, Draft) {
	c := Catalog{Schema: CatalogSchema, Records: map[string]Record{}, BlobAssets: make(map[string]string, count)}
	d := Draft{ID: "blob-budget", Name: "Blob budget fixture", Profiles: make([]Profile, count)}
	for i := range d.Profiles {
		id := fmt.Sprintf("fixture-%d", i)
		c.BlobAssets[id] = fmt.Sprintf("%02x", 0x40+i) + strings.Repeat("00", bytesPerBlob-1)
		d.Profiles[i] = Profile{ID: id, Protocol: intent.PacketProtocolUDP, Ports: []uint16{443 + uint16(i)},
			Payload: QUICInitial, QUICRepeats: 1, QUICBlobRef: id}
	}
	return c, d
}

func TestNativeBlobsUseDefinitionAndArgumentBudgets(t *testing.T) {
	// Nine references and 1,260 total bytes do not oversize one datagram.
	const count = 9
	c, d := namedBlobBudgetFixture(count, 140)
	r, err := c.SealDraft(d)
	if err != nil || len(r.Definition.BlobData) != count {
		t.Fatalf("seal managed blobs: count=%d err=%v", len(r.Definition.BlobData), err)
	}
	c.Records[d.ID] = r
	transfer, err := c.Export(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := (Catalog{Schema: CatalogSchema, Records: map[string]Record{}}).WithTransfer("imported", transfer)
	if err != nil || len(imported.Records["imported"].Definition.BlobData) != count {
		t.Fatalf("import managed blobs: %v", err)
	}
	argv, err := r.Definition.Compile("/engine", 42, 0x10000, 0x40000000)
	if err != nil || strings.Count(strings.Join(argv, "\n"), "--blob=solovey_blob_") != count {
		t.Fatalf("compile managed blobs: %v", err)
	}
	larger, draft := namedBlobBudgetFixture(count, 1200)
	large, err := larger.SealDraft(draft)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(large.Definition)
	if err != nil || len(encoded) <= 8<<10 {
		t.Fatalf("the sealed blob definition should exceed the old limit: %d, %v", len(encoded), err)
	}
	if _, err := large.Definition.Compile("/engine", 42, 0x10000, 0x40000000); err != nil {
		t.Fatalf("the active blob definition fits the real argument budget: %v", err)
	}
}
