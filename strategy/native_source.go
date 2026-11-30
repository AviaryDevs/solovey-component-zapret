package strategy

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
	"unsafe"
)

// SourceSpan points to a token using one-based UTF-8 byte columns, with an
// exclusive end. Source is authoring data, never passed to nfqws2.
type SourceSpan struct {
	Line   int `json:"line"`
	Column int `json:"column"`
	End    int `json:"end"`
}

type sourceToken struct {
	SourceSpan
	text       string
	start, end int
}

const nativeTokenBytes = int(unsafe.Sizeof(sourceToken{}))

type nativeOptionError struct {
	token sourceToken
	err   error
}

func (e *nativeOptionError) Error() string {
	key, _, _ := strings.Cut(e.token.text, "=")
	return fmt.Sprintf("line %d, column %d (%s): %v", e.token.Line, e.token.Column, key, e.err)
}

func (e *nativeOptionError) Unwrap() error { return e.err }

func (t sourceToken) invalid(err error) error { return &nativeOptionError{token: t, err: err} }

func nativeSource(text string) ([]sourceToken, error) {
	return nativeSourceWithin(text, nil)
}

// Budget the option index for imports, including short tokens whose index
// entries can occupy more space than their source text.
func nativeSourceWithin(text string, workspace *int) ([]sourceToken, error) {
	if !utf8.ValidString(text) || strings.ContainsFunc(text, func(c rune) bool {
		return unicode.IsControl(c) && c != '\r' && c != '\n' && c != '\t'
	}) {
		return nil, fmt.Errorf("%w: expected UTF-8 native options and comments, without control characters", ErrInvalidStrategy)
	}
	var tokens []sourceToken
	lineNumber, start := 1, 0
	for line := range strings.SplitSeq(text, "\n") {
		for i := 0; i < len(line); {
			if i == 0 && start == 0 && strings.HasPrefix(line, "\ufeff") {
				i = len("\ufeff")
				continue
			}
			if sourceSpace(line[i]) {
				i++
				continue
			}
			if line[i] == '#' {
				break
			}
			j, quoted := i, false
			for ; j < len(line) && (quoted || !sourceSpace(line[j])); j++ {
				if line[j] == '"' {
					quoted = !quoted
				}
			}
			if workspace != nil {
				if *workspace < nativeTokenBytes {
					return nil, fmt.Errorf("%w: native option index at line %d needs %d more bytes with %d remaining in the preset expansion workspace", ErrInvalidStrategy, lineNumber, nativeTokenBytes, *workspace)
				}
				*workspace -= nativeTokenBytes
			}
			tokens = append(tokens, sourceToken{SourceSpan{lineNumber, i + 1, j + 1}, line[i:j], start + i, start + j})
			i = j
		}
		start += len(line) + 1
		lineNumber++
	}
	// getopt_long accepts a separate value for --import. Keep the original
	// byte range so the preset rewriter does not normalize the author's text.
	options := tokens[:0]
	for i := 0; i < len(tokens); i++ {
		token := tokens[i]
		if token.text == "--import" && i+1 < len(tokens) && !strings.HasPrefix(tokens[i+1].text, "--") {
			i++
			token.text += "=" + tokens[i].text
			token.end = tokens[i].end
			if token.Line == tokens[i].Line {
				token.End = tokens[i].End
			}
		}
		options = append(options, token)
	}
	return options, nil
}

// nativeProfileEnd finds the next --new boundary, starting inside a profile.
func nativeProfileEnd(tokens []sourceToken, start int) int {
	end := start + 1
	for end < len(tokens) && tokens[end].text != "--new" && !strings.HasPrefix(tokens[end].text, "--new=") {
		end++
	}
	return end
}

func nativeProfileSkipped(tokens []sourceToken) bool {
	for _, token := range tokens {
		if token.text == "--skip" {
			return true
		}
	}
	return false
}

// A skipped block may preserve profile data outside the active grammar.
// Engine-wide directives keep their own scope even inside that block.
func skippedNativeOption(key string, hasValue bool) bool {
	switch key {
	case "--skip":
		return !hasValue
	case "--cookie", "--filter-icmp", "--filter-ipp", "--filter-mark":
		return hasValue
	default:
		return isProfileOption(key) || fileListKind(key) != ""
	}
}

func sourceSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' }
