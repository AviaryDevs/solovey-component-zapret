package strategy

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	CatalogSchema  = "solovey.zapret-catalog/v1"
	TransferSchema = "solovey.zapret-transfer/v1"
	EngineCommit   = "038c97e5819df10f8e8c22a2f1fffe57f2f7379b"
	EngineVersion  = "v1.0.7"
	EngineLicense  = "MIT"
)

// Record retains raw editor text and a separate sealed runtime definition.
// Only Definition is ever sent across the privileged boundary.
type Record struct {
	Name        string         `json:"name"`
	Raw         string         `json:"raw"`
	Definition  Strategy       `json:"definition"`
	ListRefs    ListRefs       `json:"listRefs,omitempty"`
	Origin      *PresetOrigin  `json:"origin,omitempty"`
	InactiveLua []LuaReference `json:"inactiveLua,omitempty"`
}

// LuaSelections returns the editor selections in load order. Runtime callers
// must use Definition.ManagedLua to read only executable dependencies.
func (r Record) LuaSelections() []LuaReference {
	if len(r.InactiveLua) != 0 {
		return r.InactiveLua
	}
	return r.Definition.ManagedLua
}

// VisualEditable reports whether the visual editor can regenerate the source
// without losing native-only fields, comments or layout.
func (r Record) VisualEditable() bool {
	if len(r.LuaSelections()) != 0 {
		return false
	}
	parsed, err := parseNative(r.Definition.ID, r.Raw)
	if err != nil {
		return false
	}
	for _, p := range parsed.Profiles {
		if p.Pass || p.L7Filter != "" || len(p.TCPWindowActions) != 0 {
			return false
		}
	}
	parsed.BlobData = r.Definition.BlobData
	formatted, err := FormatNative(parsed)
	return err == nil && formatted == r.Raw
}

type Catalog struct {
	Schema       string               `json:"schema"`
	Records      map[string]Record    `json:"records"`
	Lists        map[string]NamedList `json:"lists,omitempty"`
	BlobAssets   map[string]string    `json:"blobAssets,omitempty"`
	LuaDrafts    map[string]LuaDraft  `json:"luaDrafts,omitempty"`
	LuaRevisions map[string]LuaDraft  `json:"luaRevisions,omitempty"`
}

type Draft struct {
	ID            string         `json:"id"`
	Name          string         `json:"name"`
	Raw           *string        `json:"raw,omitempty"`
	Profiles      []Profile      `json:"profiles,omitempty"`
	ListRefs      ListRefs       `json:"listRefs,omitempty"`
	ManagedLua    []LuaReference `json:"managedLua,omitempty"`
	origin        *PresetOrigin
	luaSources    map[string]LuaDraft
	listWorkspace *int
	// A saved or transferred strategy must not adopt same-name catalog assets.
	blobSelection *map[string]string
}

// Transfer binds the strategy to the immutable engine and assets. Referenced
// native data travels with the strategy; imports install no files or scripts.
type Transfer struct {
	Schema       string               `json:"schema"`
	EngineCommit string               `json:"engineCommit"`
	License      string               `json:"license"`
	Assets       []AssetRef           `json:"assets,omitempty"`
	Blobs        []AssetRef           `json:"blobs,omitempty"`
	Strategy     Record               `json:"strategy"`
	Lists        map[string]NamedList `json:"lists,omitempty"`
	BlobAssets   map[string]string    `json:"blobAssets,omitempty"`
	LuaSources   map[string]LuaDraft  `json:"luaSources,omitempty"`
}

func SealDraft(d Draft) (Record, error) { return (Catalog{}).SealDraft(d) }

func (c Catalog) SealDraft(d Draft) (Record, error) {
	if d.Name == "" || len(d.Name) > 120 || !utf8.ValidString(d.Name) || strings.TrimSpace(d.Name) != d.Name || strings.ContainsFunc(d.Name, unicode.IsControl) {
		return Record{}, errors.New("enter a strategy name of at most 120 UTF-8 bytes")
	}
	var raw string
	if d.Raw != nil {
		if len(d.Profiles) != 0 {
			return Record{}, errors.New("provide raw text or ordered profiles, not both")
		}
		raw = *d.Raw
		if existing, ok := c.Records[d.ID]; d.blobSelection == nil && ok && existing.Raw == raw {
			d.blobSelection = &existing.Definition.BlobData
		}
	} else {
		compiled := Strategy{Schema: Schema, ID: d.ID, Profiles: d.Profiles, Assets: nativeAssets(d.Profiles), ManagedLua: activeLua(d.Profiles, d.ManagedLua)}
		compiled, err := c.resolveBlobs(compiled, d.blobSelection)
		if err != nil {
			return Record{}, err
		}
		raw, err = FormatNative(compiled)
		if err != nil {
			return Record{}, err
		}
	}
	if _, err := c.resolveLua(d.ManagedLua, false); err != nil {
		return Record{}, err
	}
	workspace := MaxPresetExpandedBytes
	if d.listWorkspace != nil {
		workspace = *d.listWorkspace
	}
	var listProjection nativeListProjection
	definition, err := parseNativeWithin(d.ID, raw, d.ManagedLua, &listProjection, workspace)
	if err != nil {
		return Record{}, err
	}
	listRefs, effective, err := listProjection.resolve(d.ListRefs)
	if err != nil {
		return Record{}, err
	}
	if err := c.checkInactiveLists(listProjection, listRefs); err != nil {
		return Record{}, err
	}
	if len(listProjection.active) != 0 {
		if err := checkProjectedListBudget(c.Lists, effective, workspace); err != nil {
			return Record{}, err
		}
	}
	definition, err = c.resolveBlobs(definition, d.blobSelection)
	if err != nil {
		return Record{}, err
	}
	definition, err = Seal(definition)
	if err != nil {
		return Record{}, err
	}
	origin := d.origin
	if existing, ok := c.Records[d.ID]; ok {
		origin = existing.Origin
	}
	if origin != nil {
		origin = new(*origin)
	}
	record := Record{Name: d.Name, Raw: raw, Definition: definition, ListRefs: listRefs, Origin: origin}
	if len(definition.ManagedLua) == 0 {
		record.InactiveLua = slices.Clone(d.ManagedLua)
	}
	return c.withResolvedLists(record, effective)
}

func (r Record) Validate() error { return (Catalog{}).validateRecord(r) }

func (c Catalog) validateRecord(r Record) error {
	if r.Origin != nil && !r.Origin.valid() {
		return errors.New("invalid preset origin")
	}
	checked, err := c.SealDraft(Draft{ID: r.Definition.ID, Name: r.Name, Raw: &r.Raw, ListRefs: r.ListRefs,
		ManagedLua: r.LuaSelections(), blobSelection: &r.Definition.BlobData})
	if err != nil {
		return err
	}
	if _, err := r.Definition.Verified(); err != nil || r.Definition.Revision != checked.Definition.Revision ||
		!maps.Equal(r.ListRefs, checked.ListRefs) || !slices.Equal(r.InactiveLua, checked.InactiveLua) {
		return errors.New("strategy native text and sealed definition do not match")
	}
	return nil
}

// Export creates a standalone transfer for a record without named lists.
// Use Catalog.Export when a record references catalog-owned lists.
func (r Record) Export() Transfer {
	return Transfer{Schema: TransferSchema, EngineCommit: EngineCommit, License: EngineLicense,
		Assets: r.Definition.Assets, Blobs: r.Definition.BlobRefs(), Strategy: r, BlobAssets: maps.Clone(r.Definition.BlobData)}
}

func (t Transfer) Import() (Draft, error) {
	if t.Schema != TransferSchema || t.EngineCommit != EngineCommit || t.License != EngineLicense || len(t.Assets) != len(t.Strategy.Definition.Assets) {
		return Draft{}, errors.New("unsupported Zapret engine, asset or license provenance")
	}
	for i, asset := range t.Assets {
		if asset != t.Strategy.Definition.Assets[i] {
			return Draft{}, errors.New("strategy asset references do not match its definition")
		}
	}
	if len(t.Blobs) != 0 {
		if refs := t.Strategy.Definition.BlobRefs(); len(refs) != 1 || len(t.Blobs) != 1 || t.Blobs[0] != refs[0] {
			return Draft{}, errors.New("strategy blob does not match its pinned native action")
		}
	}
	c := Catalog{Lists: t.Lists, BlobAssets: t.BlobAssets, LuaRevisions: t.LuaSources}
	if err := c.validateLists(); err != nil {
		return Draft{}, err
	}
	if err := c.validateBlobAssets(); err != nil {
		return Draft{}, err
	}
	if err := c.validateRecord(t.Strategy); err != nil {
		return Draft{}, err
	}
	if len(t.Lists) != len(namedListIDs(t.Strategy.ListRefs)) {
		return Draft{}, errors.New("transfer includes unused native lists")
	}
	if len(t.BlobAssets) != len(t.Strategy.Definition.BlobData) {
		return Draft{}, errors.New("transfer includes unused native blobs")
	}
	refs := t.Strategy.LuaSelections()
	if len(t.LuaSources) != len(refs) {
		return Draft{}, errors.New("transfer includes unused managed Lua sources")
	}
	draft := Draft{ID: t.Strategy.Definition.ID, Name: t.Strategy.Name, Raw: &t.Strategy.Raw, ListRefs: t.Strategy.ListRefs,
		origin: t.Strategy.Origin, blobSelection: &t.Strategy.Definition.BlobData}
	if len(refs) != 0 {
		draft.luaSources = make(map[string]LuaDraft, len(refs))
		for _, ref := range refs {
			source := t.LuaSources[ref.key()]
			// A local author's identity in a transfer is provenance, not a local grant.
			if source.Origin == "administrator" {
				source.Imported = true
				if source.SourceRef == "" {
					source.SourceRef = "Imported from a strategy package; original source reference was not supplied"
				}
			}
			selection := LuaReference{ID: ref.ID, Revision: source.Revision()}
			draft.ManagedLua = append(draft.ManagedLua, selection)
			draft.luaSources[selection.key()] = source
		}
	}
	return draft, nil
}

func (c Catalog) Validate() error {
	if c.Schema != CatalogSchema || c.Records == nil {
		return errors.New("invalid Zapret catalog")
	}
	if err := c.validateLists(); err != nil {
		return err
	}
	if err := c.validateBlobAssets(); err != nil {
		return err
	}
	for id, draft := range c.LuaDrafts {
		if err := draft.validate(id); err != nil {
			return fmt.Errorf("Lua draft %q: %w", id, err)
		}
	}
	for key, draft := range c.LuaRevisions {
		id, revision, _ := strings.Cut(key, "/")
		if !luaRevision.MatchString(revision) || draft.Revision() != revision || draft.validate(id) != nil {
			return errors.New("invalid stored managed Lua revision")
		}
	}
	for id, record := range c.Records {
		if id != record.Definition.ID {
			return errors.New("invalid Zapret catalog strategy identity")
		}
		if err := c.validateRecord(record); err != nil {
			return fmt.Errorf("strategy %q: %w", id, err)
		}
	}
	return nil
}

// Revision fences editor changes, including changes to names or whitespace
// that intentionally leave the runtime definition unchanged.
func (c Catalog) Revision() string {
	data, _ := json.Marshal(c)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
