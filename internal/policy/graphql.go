package policy

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

var (
	// ErrGraphQLOperationDenied is returned when a GraphQL operation violates
	// graphql_operations allowlist or graphql_deny_mutations policy.
	ErrGraphQLOperationDenied = errors.New("policy: GraphQL operation denied by policy")
	// ErrGraphQLBatchDenied is returned when a policy-inspected GraphQL mutation
	// attempts to smuggle multiple root fields (aliased batching) or root-level
	// fragment spreads.
	ErrGraphQLBatchDenied = errors.New("policy: batched or fragment-spread GraphQL mutations are not permitted on inspected endpoints")
	// ErrGraphQLInlineLiteralDenied is returned when a financially-inspected
	// GraphQL mutation embeds inline string/number literals in root field
	// arguments or variable default values instead of passing values via JSON
	// variables (preventing query-vs-variables smuggling).
	ErrGraphQLInlineLiteralDenied = errors.New("policy: inline literal arguments or variable defaults are not permitted on financially-inspected GraphQL mutations (pass values via variables)")
)

type gqlTokKind int

const (
	gqlTokEOF gqlTokKind = iota
	gqlTokName
	gqlTokString
	gqlTokNumber
	gqlTokPunct
)

type gqlToken struct {
	kind gqlTokKind
	val  string
}

type gqlOperation struct {
	opType           string // "query", "mutation", "subscription"
	name             string
	rootFieldCount   int
	hasRootFragment  bool
	hasInlineLiteral bool
}

func extractStrictGraphQL(body []byte, query url.Values, cfg *ExtractConfig, out *ExtractedIntent) ([]byte, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, errors.New("policy: empty GraphQL JSON body")
	}
	root, canon, err := strictParseJSON(trimmed)
	if err != nil {
		return nil, err
	}
	rootObj, ok := root.(map[string]any)
	if !ok {
		return nil, errors.New("policy: GraphQL payload must be a JSON object (batched JSON arrays rejected)")
	}
	if err := rejectQueryFieldConflicts(query, cfg); err != nil {
		return nil, err
	}

	rawQuery, ok := rootObj["query"]
	if !ok || rawQuery == nil {
		return nil, errors.New("policy: GraphQL payload missing required 'query' string")
	}
	gqlQuery, ok := rawQuery.(string)
	if !ok || strings.TrimSpace(gqlQuery) == "" {
		return nil, errors.New("policy: GraphQL 'query' field must be a non-empty string")
	}

	var reqOpName string
	if rawOp, exists := rootObj["operationName"]; exists && rawOp != nil {
		opStr, err := strictStringField("operationName", rawOp)
		if err != nil {
			return nil, err
		}
		reqOpName = opStr
	}

	ops, err := parseGraphQLDocument(gqlQuery)
	if err != nil {
		return nil, err
	}
	if len(ops) == 0 {
		return nil, errors.New("policy: GraphQL document contains no executable operation")
	}

	var selected *gqlOperation
	if len(ops) == 1 {
		if reqOpName != "" && ops[0].name != reqOpName {
			return nil, fmt.Errorf("policy: GraphQL operationName %q does not match document operation %q", reqOpName, ops[0].name)
		}
		selected = &ops[0]
	} else {
		if reqOpName == "" {
			return nil, errors.New("policy: GraphQL document with multiple operations requires explicit operationName")
		}
		matches := 0
		for i := range ops {
			if ops[i].name == reqOpName {
				selected = &ops[i]
				matches++
			}
		}
		if matches == 0 {
			return nil, fmt.Errorf("policy: GraphQL operationName %q not found in document", reqOpName)
		}
		if matches > 1 {
			return nil, fmt.Errorf("policy: duplicate GraphQL operation %q in document", reqOpName)
		}
	}

	out.GraphQLType = selected.opType
	out.GraphQLOperation = selected.name

	if cfg.GraphQLDenyMutations && (selected.opType == "mutation" || selected.opType == "subscription") {
		return nil, fmt.Errorf("%w: %s %q is forbidden (read-only GraphQL policy)", ErrGraphQLOperationDenied, selected.opType, selected.name)
	}
	if len(cfg.GraphQLOperations) > 0 {
		allowed := false
		for _, op := range cfg.GraphQLOperations {
			if selected.name != "" && selected.name == op {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, fmt.Errorf("%w: operation %q is not in graphql_operations allowlist", ErrGraphQLOperationDenied, selected.name)
		}
	}

	// Guard against GraphQL aliased batch-mutation smuggling, root fragment hiding,
	// and inline-literal/variable-default smuggling whenever financial fields or
	// operation allowlists guard this endpoint.
	if selected.opType == "mutation" && (cfg.Amount != "" || cfg.Payee != "" || len(cfg.GraphQLOperations) > 0) {
		if selected.hasRootFragment {
			return nil, fmt.Errorf("%w: root-level fragment spread in mutation %q", ErrGraphQLBatchDenied, selected.name)
		}
		if selected.rootFieldCount != 1 {
			return nil, fmt.Errorf("%w: mutation %q has %d root selection fields (expected exactly 1)", ErrGraphQLBatchDenied, selected.name, selected.rootFieldCount)
		}
		if (cfg.Amount != "" || cfg.Payee != "") && selected.hasInlineLiteral {
			return nil, fmt.Errorf("%w: mutation %q contains inline string/number literal in arguments or variable defaults", ErrGraphQLInlineLiteralDenied, selected.name)
		}
	}

	if cfg.Currency != "" {
		if rawVal, ok := resolveJSONPath(root, cfg.Currency); ok && rawVal != nil {
			s, err := strictStringField("currency", rawVal)
			if err != nil {
				return nil, err
			}
			out.Currency = strings.ToUpper(s)
		}
	}
	if out.Currency == "" && cfg.CurrencyDefault != "" {
		out.Currency = cfg.CurrencyDefault
	}

	if cfg.Amount != "" {
		if rawVal, ok := resolveJSONPath(root, cfg.Amount); ok && rawVal != nil {
			minor, err := parseAmountValue(rawVal, cfg.AmountScale)
			if err != nil {
				return nil, fmt.Errorf("policy: invalid GraphQL amount at %q: %w", cfg.Amount, err)
			}
			out.AmountMinor = &minor
			out.AmountDisplay = FormatAmountDisplay(minor, cfg.AmountScale, cfg.MinorUnitDigits)
		}
	}

	if cfg.Payee != "" {
		if rawVal, ok := resolveJSONPath(root, cfg.Payee); ok && rawVal != nil {
			s, err := strictStringField("payee", rawVal)
			if err != nil {
				return nil, err
			}
			out.Payee = s
		}
	}

	return canon, nil
}

func lexGraphQL(src string) ([]gqlToken, error) {
	var toks []gqlToken
	n := len(src)
	i := 0
	for i < n {
		c := src[i]
		// Skip whitespace, BOM, and insignificant GraphQL commas.
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' {
			i++
			continue
		}
		if i+2 < n && src[i] == 0xEF && src[i+1] == 0xBB && src[i+2] == 0xBF {
			i += 3
			continue
		}
		// Skip GraphQL comments (# ... newline).
		if c == '#' {
			for i < n && src[i] != '\n' && src[i] != '\r' {
				i++
			}
			continue
		}
		// Reject NUL and other illegal control bytes.
		if c < 0x20 || c == 0x7f {
			return nil, fmt.Errorf("policy: illegal control character 0x%02x in GraphQL query", c)
		}
		// Spread punctuator "..."
		if c == '.' {
			if i+2 < n && src[i+1] == '.' && src[i+2] == '.' {
				toks = append(toks, gqlToken{kind: gqlTokPunct, val: "..."})
				i += 3
				continue
			}
			return nil, errors.New("policy: unexpected '.' in GraphQL query")
		}
		// Single-char punctuators.
		switch c {
		case '!', '$', '&', '(', ')', ':', '=', '@', '[', ']', '{', '|', '}':
			toks = append(toks, gqlToken{kind: gqlTokPunct, val: string(c)})
			i++
			continue
		}
		// Block strings """...""" and single-line strings "...".
		if c == '"' {
			if i+2 < n && src[i+1] == '"' && src[i+2] == '"' {
				i += 3
				start := i
				closed := false
				for i < n {
					if src[i] == '\\' && i+3 < n && src[i+1] == '"' && src[i+2] == '"' && src[i+3] == '"' {
						i += 4
						continue
					}
					if i+2 < n && src[i] == '"' && src[i+1] == '"' && src[i+2] == '"' {
						toks = append(toks, gqlToken{kind: gqlTokString, val: src[start:i]})
						i += 3
						closed = true
						break
					}
					i++
				}
				if !closed {
					return nil, errors.New("policy: unterminated GraphQL block string")
				}
				continue
			}
			i++
			start := i
			closed := false
			for i < n {
				ch := src[i]
				if ch == '\n' || ch == '\r' || ch == 0 {
					return nil, errors.New("policy: unterminated GraphQL string literal")
				}
				if ch == '\\' {
					if i+1 >= n {
						return nil, errors.New("policy: unterminated escape in GraphQL string")
					}
					i += 2
					continue
				}
				if ch == '"' {
					toks = append(toks, gqlToken{kind: gqlTokString, val: src[start:i]})
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, errors.New("policy: unterminated GraphQL string literal")
			}
			continue
		}
		// Names [_A-Za-z][_0-9A-Za-z]*
		if isGQLNameStart(c) {
			start := i
			i++
			for i < n && isGQLNameContinue(src[i]) {
				i++
			}
			toks = append(toks, gqlToken{kind: gqlTokName, val: src[start:i]})
			continue
		}
		// Numbers (IntValue / FloatValue)
		if c == '-' || (c >= '0' && c <= '9') {
			start := i
			if c == '-' {
				i++
				if i >= n || src[i] < '0' || src[i] > '9' {
					return nil, errors.New("policy: malformed negative number in GraphQL query")
				}
			}
			for i < n && src[i] >= '0' && src[i] <= '9' {
				i++
			}
			if i < n && src[i] == '.' {
				i++
				if i >= n || src[i] < '0' || src[i] > '9' {
					return nil, errors.New("policy: malformed fractional number in GraphQL query")
				}
				for i < n && src[i] >= '0' && src[i] <= '9' {
					i++
				}
			}
			if i < n && (src[i] == 'e' || src[i] == 'E') {
				i++
				if i < n && (src[i] == '+' || src[i] == '-') {
					i++
				}
				if i >= n || src[i] < '0' || src[i] > '9' {
					return nil, errors.New("policy: malformed exponent in GraphQL query")
				}
				for i < n && src[i] >= '0' && src[i] <= '9' {
					i++
				}
			}
			toks = append(toks, gqlToken{kind: gqlTokNumber, val: src[start:i]})
			continue
		}
		return nil, fmt.Errorf("policy: unexpected character %q in GraphQL query", c)
	}
	return toks, nil
}

func isGQLNameStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isGQLNameContinue(c byte) bool {
	return isGQLNameStart(c) || (c >= '0' && c <= '9')
}

func parseGraphQLDocument(src string) ([]gqlOperation, error) {
	toks, err := lexGraphQL(src)
	if err != nil {
		return nil, err
	}
	if len(toks) == 0 {
		return nil, errors.New("policy: empty GraphQL document")
	}

	var ops []gqlOperation
	pos := 0
	for pos < len(toks) {
		t := toks[pos]
		// Shorthand anonymous query: { ... }
		if t.kind == gqlTokPunct && t.val == "{" {
			fields, hasFrag, hasLit, nextPos, err := scanRootSelectionSet(toks, pos)
			if err != nil {
				return nil, err
			}
			ops = append(ops, gqlOperation{
				opType:           "query",
				name:             "",
				rootFieldCount:   fields,
				hasRootFragment:  hasFrag,
				hasInlineLiteral: hasLit,
			})
			pos = nextPos
			continue
		}
		if t.kind != gqlTokName {
			return nil, fmt.Errorf("policy: unexpected GraphQL token %q at document top level", t.val)
		}
		switch t.val {
		case "query", "mutation", "subscription":
			opType := t.val
			pos++
			opName := ""
			if pos < len(toks) && toks[pos].kind == gqlTokName {
				opName = toks[pos].val
				pos++
			}
			hasLit := false
			// Optional variable definitions: ($a: Int = 1, ...)
			if pos < len(toks) && toks[pos].kind == gqlTokPunct && toks[pos].val == "(" {
				endPos, err := skipBalanced(toks, pos, "(", ")")
				if err != nil {
					return nil, err
				}
				if sliceContainsLiteral(toks[pos+1 : endPos-1]) {
					hasLit = true
				}
				pos = endPos
			}
			// Optional directives: @dir(...)
			nextPos, err := skipDirectives(toks, pos)
			if err != nil {
				return nil, err
			}
			pos = nextPos
			if pos >= len(toks) || toks[pos].kind != gqlTokPunct || toks[pos].val != "{" {
				return nil, fmt.Errorf("policy: expected '{' starting selection set for GraphQL %s %q", opType, opName)
			}
			fields, hasFrag, selHasLit, nextPos, err := scanRootSelectionSet(toks, pos)
			if err != nil {
				return nil, err
			}
			ops = append(ops, gqlOperation{
				opType:           opType,
				name:             opName,
				rootFieldCount:   fields,
				hasRootFragment:  hasFrag,
				hasInlineLiteral: hasLit || selHasLit,
			})
			pos = nextPos
		case "fragment":
			pos++
			if pos >= len(toks) || toks[pos].kind != gqlTokName {
				return nil, errors.New("policy: expected fragment name in GraphQL document")
			}
			pos++
			if pos >= len(toks) || toks[pos].kind != gqlTokName || toks[pos].val != "on" {
				return nil, errors.New("policy: expected 'on' in GraphQL fragment definition")
			}
			pos++
			if pos >= len(toks) || toks[pos].kind != gqlTokName {
				return nil, errors.New("policy: expected type condition in GraphQL fragment definition")
			}
			pos++
			nextPos, err := skipDirectives(toks, pos)
			if err != nil {
				return nil, err
			}
			pos = nextPos
			if pos >= len(toks) || toks[pos].kind != gqlTokPunct || toks[pos].val != "{" {
				return nil, errors.New("policy: expected '{' in GraphQL fragment definition")
			}
			nextPos, err = skipBalanced(toks, pos, "{", "}")
			if err != nil {
				return nil, err
			}
			pos = nextPos
		default:
			return nil, fmt.Errorf("policy: unsupported top-level GraphQL keyword %q", t.val)
		}
	}
	return ops, nil
}

// scanRootSelectionSet scans a top-level operation's `{ ... }` selection set,
// counting root fields, detecting root-level fragment spreads (`...`), and
// flagging inline string/number literals inside root field arguments.
func scanRootSelectionSet(toks []gqlToken, start int) (fieldCount int, hasFragment bool, hasInlineLiteral bool, nextPos int, err error) {
	if start >= len(toks) || toks[start].kind != gqlTokPunct || toks[start].val != "{" {
		return 0, false, false, start, errors.New("policy: expected '{' in GraphQL selection set")
	}
	pos := start + 1
	for pos < len(toks) {
		t := toks[pos]
		if t.kind == gqlTokPunct && t.val == "}" {
			if fieldCount == 0 && !hasFragment {
				return 0, false, false, pos + 1, errors.New("policy: empty GraphQL selection set")
			}
			return fieldCount, hasFragment, hasInlineLiteral, pos + 1, nil
		}
		// Fragment spread (...FragName) or inline fragment (... on Type { ... } or ... { ... }).
		if t.kind == gqlTokPunct && t.val == "..." {
			hasFragment = true
			pos++
			if pos < len(toks) && toks[pos].kind == gqlTokName {
				if toks[pos].val == "on" {
					pos++
					if pos >= len(toks) || toks[pos].kind != gqlTokName {
						return 0, true, hasInlineLiteral, pos, errors.New("policy: expected type name after '... on' in GraphQL")
					}
					pos++
				} else {
					// Named fragment spread
					pos++
				}
			}
			pos, err = skipDirectives(toks, pos)
			if err != nil {
				return 0, true, hasInlineLiteral, pos, err
			}
			if pos < len(toks) && toks[pos].kind == gqlTokPunct && toks[pos].val == "{" {
				pos, err = skipBalanced(toks, pos, "{", "}")
				if err != nil {
					return 0, true, hasInlineLiteral, pos, err
				}
			}
			continue
		}
		// Field selection: [alias :] name [(args)] [@directives] [{ subselection }]
		if t.kind != gqlTokName {
			return 0, hasFragment, hasInlineLiteral, pos, fmt.Errorf("policy: unexpected token %q in GraphQL selection set", t.val)
		}
		fieldCount++
		pos++
		// Optional alias: name : realName
		if pos < len(toks) && toks[pos].kind == gqlTokPunct && toks[pos].val == ":" {
			pos++
			if pos >= len(toks) || toks[pos].kind != gqlTokName {
				return 0, hasFragment, hasInlineLiteral, pos, errors.New("policy: expected field name after ':' alias in GraphQL")
			}
			pos++
		}
		// Optional arguments (...)
		if pos < len(toks) && toks[pos].kind == gqlTokPunct && toks[pos].val == "(" {
			endPos, err := skipBalanced(toks, pos, "(", ")")
			if err != nil {
				return 0, hasFragment, hasInlineLiteral, pos, err
			}
			if sliceContainsLiteral(toks[pos+1 : endPos-1]) {
				hasInlineLiteral = true
			}
			pos = endPos
		}
		// Optional directives
		pos, err = skipDirectives(toks, pos)
		if err != nil {
			return 0, hasFragment, hasInlineLiteral, pos, err
		}
		// Optional nested selection set { ... }
		if pos < len(toks) && toks[pos].kind == gqlTokPunct && toks[pos].val == "{" {
			pos, err = skipBalanced(toks, pos, "{", "}")
			if err != nil {
				return 0, hasFragment, hasInlineLiteral, pos, err
			}
		}
	}
	return 0, hasFragment, hasInlineLiteral, pos, errors.New("policy: unterminated GraphQL selection set")
}

func sliceContainsLiteral(toks []gqlToken) bool {
	for _, tok := range toks {
		if tok.kind == gqlTokString || tok.kind == gqlTokNumber {
			return true
		}
	}
	return false
}

func skipDirectives(toks []gqlToken, pos int) (int, error) {
	for pos < len(toks) && toks[pos].kind == gqlTokPunct && toks[pos].val == "@" {
		pos++
		if pos >= len(toks) || toks[pos].kind != gqlTokName {
			return pos, errors.New("policy: expected directive name after '@' in GraphQL")
		}
		pos++
		if pos < len(toks) && toks[pos].kind == gqlTokPunct && toks[pos].val == "(" {
			var err error
			pos, err = skipBalanced(toks, pos, "(", ")")
			if err != nil {
				return pos, err
			}
		}
	}
	return pos, nil
}

func skipBalanced(toks []gqlToken, start int, open, close string) (int, error) {
	if start >= len(toks) || toks[start].kind != gqlTokPunct || toks[start].val != open {
		return start, fmt.Errorf("policy: expected %q in GraphQL", open)
	}
	depth := 0
	for pos := start; pos < len(toks); pos++ {
		if toks[pos].kind == gqlTokPunct {
			if toks[pos].val == open {
				depth++
			} else if toks[pos].val == close {
				depth--
				if depth == 0 {
					return pos + 1, nil
				}
			}
		}
	}
	return len(toks), fmt.Errorf("policy: unbalanced %q in GraphQL query", open)
}
