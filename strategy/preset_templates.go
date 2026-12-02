package strategy

import (
	"crypto/sha256"
	"fmt"
	"slices"
)

const (
	presetReferenceCommit  = "4934082a4069e2e66e35668cf6a03cf4c8de16d2"
	presetReferenceVersion = "22.0.0.0"
	presetRefreshCommit    = "47a1b0d7c4acb0426bdaf0c2f03a40df458a7e91"
	presetRefreshVersion   = "dev-47a1b0d7"
	presetTemplateFormat   = "solovey-zapret-template"
)

type PresetTemplate struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Description   string `json:"description"`
	Category      string `json:"category"`
	Compatibility string `json:"compatibility"`
	Profiles      int    `json:"profiles"`
	Origin        string `json:"origin"`
	Version       string `json:"version"`
	Commit        string `json:"commit"`
	SourcePath    string `json:"sourcePath"`
	SourceBlob    string `json:"sourceBlob"`
	License       string `json:"license"`
	source        string
}

const templateTLSAction = `--filter-tcp=443
--filter-l7=tls
--payload=tls_client_hello
--lua-desync=multisplit:pos=2
`

const templateTLS = "--name=tls-split\n" + templateTLSAction

const templateWebQUIC = templateTLS + `--new=quic-initial
--filter-udp=443
--filter-l7=quic
--payload=quic_initial
--lua-desync=fake:blob=fake_default_quic:repeats=1
`

var presetTemplates = []PresetTemplate{
	referenceTemplate("tls-split", "TLS split", "One TCP profile for TLS ClientHello on port 443.", "tcp", "adapted", 1,
		"general ALT4.txt", "e27200c727eeafa8b9daf7b15b2ffdc8c5eefc8f", templateTLS),
	referenceTemplate("web-tcp-quic", "Web TCP and QUIC", "Ordered TLS and QUIC profiles on port 443, with the pinned built-in QUIC asset.", "web", "adapted", 2,
		"general ALT4.txt", "e27200c727eeafa8b9daf7b15b2ffdc8c5eefc8f", templateWebQUIC),
	refreshedTemplate("tls-pass-exception", "TLS with a pass exception", "Leave matching TLS traffic unchanged before evaluating the split profile. The exception starts with an example domain.", 2,
		"ALL TCP & UDP v1.txt", "852ea5547c18556babb5071d510247d487fcd956", `--name=pass-exception
--filter-tcp=443
--filter-l7=tls
--hostlist-domains=exempt.example.test
--out-range=-d8
--lua-desync=pass
--new=tls-split
`+templateTLSAction),
	refreshedTemplate("tcp-window", "TCP window size", "Change the outgoing advertised TCP window on selected port 443 flows using the pinned engine's wssize action.", 1,
		"Default + YouTube no QUIC + wssize.txt", "e394124a7a16cffd8c5217788eb581970aa995bf", `--name=tcp-window
--filter-tcp=443
--payload=empty
--out-range=-d8
--lua-desync=wssize:wsize=1:scale=1
`),
	refreshedTemplate("tls-inactive-ipset", "TLS with a staged IP set profile", "A TLS split profile and an inactive TCP profile with an example address. The inactive profile is not loaded into the engine.", 2,
		"Default v1 (game filter).txt", "5b617fe6fffb50e46e60274de5f28f71ae3ef4a3", `--name=staged-ipset
--skip
--filter-tcp=8443
--ipset-ip=198.51.100.2
--lua-desync=pass
--new=tls-split
`+templateTLSAction),
	refreshedTemplate("tls-circular", "TLS Circular", "Two TCP split variants with bounded reply observation. Activation requires a path qualified for TCP replies.", 1,
		"Default (circular).txt", "17561f06b8fefa0a6740f0a22bba4e6075a28ea", `--name=tls-circular
--filter-tcp=443
--filter-l7=tls
--in-range=-n32
--lua-desync=circular:fails=2
--in-range=x
--payload=tls_client_hello
--lua-desync=multisplit:pos=17:strategy=1
--lua-desync=multisplit:pos=9:strategy=2
`),
	referenceTemplate("windows-interception", "Windows interception example", "Review-only example of Windows interception and script-loading options that are not admitted on Solovey.", "reference", "preview-only", 1,
		"ALL TCP & UDP v1.txt", "d0f382e0b9fe2d13d51886507a044676f0ff4036", `# Illustrative excerpt, not a runnable Windows or Linux preset.
--wf-tcp-out=443
--lua-init=@lua/custom_funcs.lua
--name=windows-reference
--filter-tcp=443
--hostlist=lists/example.txt
`),
}

func refreshedTemplate(id, name, description string, profiles int, file, blob, source string) PresetTemplate {
	template := referenceTemplate(id, name, description, "tcp", "adapted", profiles, file, blob, source)
	template.Commit, template.Version = presetRefreshCommit, presetRefreshVersion
	return template
}

func referenceTemplate(id, name, description, category, compatibility string, profiles int, file, blob, source string) PresetTemplate {
	return PresetTemplate{ID: id, Name: name, Description: description, Category: category, Compatibility: compatibility, Profiles: profiles,
		Origin: "ZapretGUI", Commit: presetReferenceCommit, Version: presetReferenceVersion, License: "MIT (reference)",
		SourcePath: "src/presets/builtin/winws2/" + file, SourceBlob: blob, source: source}
}

func PresetTemplates() []PresetTemplate { return slices.Clone(presetTemplates) }

func (t PresetTemplate) savedOrigin() *PresetOrigin {
	if t.Compatibility != "adapted" {
		return nil
	}
	return &PresetOrigin{Format: presetTemplateFormat, Version: 1, Engine: "nfqws2", SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(t.source))),
		TemplateID: t.ID, ReferenceVersion: t.Version, ReferenceCommit: t.Commit}
}

func findTemplate(id string) (PresetTemplate, bool) {
	for _, value := range presetTemplates {
		if value.ID == id {
			return value, true
		}
	}
	return PresetTemplate{}, false
}
