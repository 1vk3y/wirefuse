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
	// graphql_operations, graphql_root_fields, or graphql_deny_mutations policy.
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
	// ErrGraphQLVariableUnbound is returned when a configured GraphQL
	// variables.<name> extraction path is not declared in the selected
	// operation's variable definitions and referenced in its root mutation
	// field arguments (V030-P1-05).
	ErrGraphQLVariableUnbound = errors.New("policy: configured GraphQL variables path is not bound to the selected mutation's arguments")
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
	rootFieldName    string // real field name of single root selection (after optional alias)
	rootFieldCount   int
	hasRootFragment  bool
	hasInlineLiteral bool
	declaredVars     map[string]struct{} // $var names declared in operation variable definitions
	referencedVars   map[string]struct{} // $var names bound in root field arguments
	argBindings      map[string]string   // dotted GraphQL root-field argument path -> $var name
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

	// Enforce GraphQL-over-HTTP JSON contract: non-null "variables" MUST be a JSON object (V030-P2-09).
	if rawVars, hasVars := rootObj["variables"]; hasVars && rawVars != nil {
		if _, isObj := rawVars.(map[string]any); !isObj {
			return nil, fmt.Errorf("policy: GraphQL 'variables' field must be a JSON object, got %T", rawVars)
		}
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
	if len(cfg.GraphQLRootFields) > 0 {
		if selected.rootFieldCount != 1 || selected.rootFieldName == "" {
			return nil, fmt.Errorf("%w: root field allowlist requires exactly 1 root selection field", ErrGraphQLOperationDenied)
		}
		allowed := false
		for _, rf := range cfg.GraphQLRootFields {
			if selected.rootFieldName == rf {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, fmt.Errorf("%w: root field %q is not in graphql_root_fields allowlist", ErrGraphQLOperationDenied, selected.rootFieldName)
		}
	}

	// Guard against GraphQL aliased batch-mutation smuggling, root fragment hiding,
	// inline-literal/variable-default smuggling, and unbound variable paths (V030-P1-05).
	if selected.opType == "mutation" && (cfg.Amount != "" || cfg.Payee != "" || len(cfg.GraphQLOperations) > 0 || len(cfg.GraphQLRootFields) > 0) {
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
		rawVal, ok, err := resolveGraphQLExtractValue(rootObj, "currency", cfg.Currency, selected, cfg.CurrencyDefault == "")
		if err != nil {
			return nil, err
		}
		if ok && rawVal != nil {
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
		rawVal, ok, err := resolveGraphQLExtractValue(rootObj, "amount", cfg.Amount, selected, true)
		if err != nil {
			return nil, err
		}
		if ok && rawVal != nil {
			minor, err := parseAmountValue(rawVal, cfg.AmountScale)
			if err != nil {
				return nil, fmt.Errorf("policy: invalid GraphQL amount at %q: %w", cfg.Amount, err)
			}
			out.AmountMinor = &minor
			out.AmountDisplay = FormatAmountDisplay(minor, cfg.AmountScale, cfg.MinorUnitDigits)
		}
	}

	if cfg.Payee != "" {
		rawVal, ok, err := resolveGraphQLExtractValue(rootObj, "payee", cfg.Payee, selected, true)
		if err != nil {
			return nil, err
		}
		if ok && rawVal != nil {
			s, err := strictStringField("payee", rawVal)
			if err != nil {
				return nil, err
			}
			out.Payee = s
		}
	}

	return canon, nil
}

// resolveGraphQLExtractValue resolves a configured GraphQL extraction path
// against the parsed root mutation argument contract (V030-P1-05):
//   - "args.<argPath>": maps the GraphQL root-field argument (or nested input
//     object field) directly to its bound $var, verifies $var is declared by
//     the operation, and resolves variables.<var>[.<subpath>]. This survives
//     client codegen variable renaming ($input -> $v0) and input-object
//     refactoring ({ amount: $a } <-> $input) while failing closed on schema
//     drift or decoy variables.
//   - "variables.<var>[.<subpath>]": resolves directly from JSON variables and
//     verifies on mutations that $<var> is both declared by the operation and
//     bound in the root field's parsed arguments.
func resolveGraphQLExtractValue(root map[string]any, fieldLabel, extractPath string, op *gqlOperation, requireArgBinding bool) (any, bool, error) {
	if strings.HasPrefix(extractPath, "args.") {
		argPath := strings.TrimPrefix(extractPath, "args.")
		if argPath == "" {
			return nil, false, fmt.Errorf("%w: %s path %q has empty argument path", ErrGraphQLVariableUnbound, fieldLabel, extractPath)
		}
		varName, remainder, found := resolveArgBinding(op.argBindings, argPath)
		if !found {
			if op.opType == "mutation" && requireArgBinding {
				return nil, false, fmt.Errorf("%w: %s argument %q is not bound to a variable in root mutation field %q", ErrGraphQLVariableUnbound, fieldLabel, argPath, op.rootFieldName)
			}
			return nil, false, nil
		}
		if _, decl := op.declaredVars[varName]; !decl {
			return nil, false, fmt.Errorf("%w: %s argument %q references undeclared variable $%s in %s %q", ErrGraphQLVariableUnbound, fieldLabel, argPath, varName, op.opType, op.name)
		}
		jsonPath := "variables." + varName
		if remainder != "" {
			jsonPath += "." + remainder
		}
		rawVal, ok := resolveJSONPath(root, jsonPath)
		return rawVal, ok, nil
	}

	rawVal, ok := resolveJSONPath(root, extractPath)
	if !ok || rawVal == nil {
		return nil, false, nil
	}
	if op.opType == "mutation" {
		if err := verifyGraphQLVarBinding(fieldLabel, extractPath, op); err != nil {
			return nil, false, err
		}
	}
	return rawVal, true, nil
}

// resolveArgBinding finds the exact or longest dotted-prefix match for argPath
// inside op.argBindings. For example:
//   - argPath="input.amount" with argBindings["input.amount"]="amt" -> ("amt", "", true)
//   - argPath="input.amount" with argBindings["input"]="v0"        -> ("v0", "amount", true)
func resolveArgBinding(bindings map[string]string, argPath string) (varName, remainder string, ok bool) {
	if len(bindings) == 0 || argPath == "" {
		return "", "", false
	}
	if v, exact := bindings[argPath]; exact {
		return v, "", true
	}
	// Walk dotted prefixes from longest to shortest.
	cur := argPath
	for {
		dot := strings.LastIndexByte(cur, '.')
		if dot <= 0 {
			return "", "", false
		}
		prefix := cur[:dot]
		if v, match := bindings[prefix]; match {
			return v, argPath[dot+1:], true
		}
		cur = prefix
	}
}

// verifyGraphQLVarBinding verifies that a configured variables.<rootVar>[...]
// path corresponds to a variable that is BOTH declared in the selected
// mutation's variable definitions AND referenced in the mutation's root field
// arguments (closes V030-P1-05 client-drift & decoy-variable desync).
func verifyGraphQLVarBinding(fieldLabel, extractPath string, op *gqlOperation) error {
	if !strings.HasPrefix(extractPath, "variables.") {
		return fmt.Errorf("%w: %s path %q must start with 'variables.' or 'args.'", ErrGraphQLVariableUnbound, fieldLabel, extractPath)
	}
	rest := strings.TrimPrefix(extractPath, "variables.")
	rootVar := rest
	if dot := strings.IndexByte(rest, '.'); dot >= 0 {
		rootVar = rest[:dot]
	}
	if rootVar == "" {
		return fmt.Errorf("%w: %s path %q has empty variable name", ErrGraphQLVariableUnbound, fieldLabel, extractPath)
	}
	if _, decl := op.declaredVars[rootVar]; !decl {
		return fmt.Errorf("%w: %s variable $%s is not declared by mutation %q", ErrGraphQLVariableUnbound, fieldLabel, rootVar, op.name)
	}
	if _, ref := op.referencedVars[rootVar]; !ref {
		return fmt.Errorf("%w: %s variable $%s is not passed to root mutation field %q", ErrGraphQLVariableUnbound, fieldLabel, rootVar, op.rootFieldName)
	}
	return nil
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
			rootName, fields, hasFrag, hasLit, refVars, argBinds, nextPos, err := scanRootSelectionSet(toks, pos)
			if err != nil {
				return nil, err
			}
			ops = append(ops, gqlOperation{
				opType:           "query",
				name:             "",
				rootFieldName:    rootName,
				rootFieldCount:   fields,
				hasRootFragment:  hasFrag,
				hasInlineLiteral: hasLit,
				referencedVars:   refVars,
				argBindings:      argBinds,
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
			var declVars map[string]struct{}
			// Optional variable definitions: ($a: Int = 1 @dir(arg: "meta"), ...)
			if pos < len(toks) && toks[pos].kind == gqlTokPunct && toks[pos].val == "(" {
				var defHasLit bool
				var err error
				declVars, defHasLit, pos, err = parseVariableDefinitions(toks, pos)
				if err != nil {
					return nil, err
				}
				if defHasLit {
					hasLit = true
				}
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
			rootName, fields, hasFrag, selHasLit, refVars, argBinds, nextPos, err := scanRootSelectionSet(toks, pos)
			if err != nil {
				return nil, err
			}
			ops = append(ops, gqlOperation{
				opType:           opType,
				name:             opName,
				rootFieldName:    rootName,
				rootFieldCount:   fields,
				hasRootFragment:  hasFrag,
				hasInlineLiteral: hasLit || selHasLit,
				declaredVars:     declVars,
				referencedVars:   refVars,
				argBindings:      argBinds,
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

// parseVariableDefinitions parses `($var: Type [= DefaultValue] [@dir(...)], ...)`
// per the GraphQL spec, recording declared variable names and distinguishing
// literal default values from directive metadata arguments (fixes V030-P2-09).
func parseVariableDefinitions(toks []gqlToken, start int) (declared map[string]struct{}, hasLiteralDefault bool, nextPos int, err error) {
	if start >= len(toks) || toks[start].kind != gqlTokPunct || toks[start].val != "(" {
		return nil, false, start, errors.New("policy: expected '(' starting GraphQL variable definitions")
	}
	declared = make(map[string]struct{})
	pos := start + 1
	for pos < len(toks) {
		if toks[pos].kind == gqlTokPunct && toks[pos].val == ")" {
			return declared, hasLiteralDefault, pos + 1, nil
		}
		if toks[pos].kind != gqlTokPunct || toks[pos].val != "$" {
			return nil, false, pos, fmt.Errorf("policy: expected '$' in GraphQL variable definition, got %q", toks[pos].val)
		}
		pos++
		if pos >= len(toks) || toks[pos].kind != gqlTokName {
			return nil, false, pos, errors.New("policy: expected variable name after '$' in GraphQL")
		}
		varName := toks[pos].val
		if _, dup := declared[varName]; dup {
			return nil, false, pos, fmt.Errorf("policy: duplicate GraphQL variable definition $%s", varName)
		}
		declared[varName] = struct{}{}
		pos++

		if pos >= len(toks) || toks[pos].kind != gqlTokPunct || toks[pos].val != ":" {
			return nil, false, pos, fmt.Errorf("policy: expected ':' after GraphQL variable $%s", varName)
		}
		pos++

		// Parse Type: NamedType | [Type] + optional !
		pos, err = skipGraphQLType(toks, pos)
		if err != nil {
			return nil, false, pos, err
		}

		// Optional default value: `= Value`
		if pos < len(toks) && toks[pos].kind == gqlTokPunct && toks[pos].val == "=" {
			pos++
			var lit bool
			lit, pos, err = scanGraphQLConstValue(toks, pos)
			if err != nil {
				return nil, false, pos, err
			}
			if lit {
				hasLiteralDefault = true
			}
		}

		// Optional variable directives: `@dir(...)` (metadata — NOT a variable default!).
		pos, err = skipDirectives(toks, pos)
		if err != nil {
			return nil, false, pos, err
		}
	}
	return nil, false, pos, errors.New("policy: unterminated GraphQL variable definitions")
}

func skipGraphQLType(toks []gqlToken, pos int) (int, error) {
	if pos >= len(toks) {
		return pos, errors.New("policy: unexpected EOF in GraphQL type")
	}
	if toks[pos].kind == gqlTokPunct && toks[pos].val == "[" {
		pos++
		var err error
		pos, err = skipGraphQLType(toks, pos)
		if err != nil {
			return pos, err
		}
		if pos >= len(toks) || toks[pos].kind != gqlTokPunct || toks[pos].val != "]" {
			return pos, errors.New("policy: expected ']' closing GraphQL list type")
		}
		pos++
	} else if toks[pos].kind == gqlTokName {
		pos++
	} else {
		return pos, fmt.Errorf("policy: unexpected token %q in GraphQL type", toks[pos].val)
	}
	if pos < len(toks) && toks[pos].kind == gqlTokPunct && toks[pos].val == "!" {
		pos++
	}
	return pos, nil
}

// scanGraphQLConstValue parses one GraphQL constant value (for variable defaults)
// and reports whether it contains any string or numeric literal.
func scanGraphQLConstValue(toks []gqlToken, pos int) (hasLiteral bool, nextPos int, err error) {
	if pos >= len(toks) {
		return false, pos, errors.New("policy: unexpected EOF in GraphQL default value")
	}
	t := toks[pos]
	switch t.kind {
	case gqlTokString, gqlTokNumber:
		return true, pos + 1, nil
	case gqlTokName:
		// Enum, true, false, null
		return false, pos + 1, nil
	case gqlTokPunct:
		switch t.val {
		case "[":
			endPos, err := skipBalanced(toks, pos, "[", "]")
			if err != nil {
				return false, pos, err
			}
			return sliceContainsLiteral(toks[pos+1 : endPos-1]), endPos, nil
		case "{":
			endPos, err := skipBalanced(toks, pos, "{", "}")
			if err != nil {
				return false, pos, err
			}
			return sliceContainsLiteral(toks[pos+1 : endPos-1]), endPos, nil
		}
	}
	return false, pos, fmt.Errorf("policy: unexpected token %q in GraphQL default value", t.val)
}

// scanRootSelectionSet scans a top-level operation's `{ ... }` selection set,
// recording the real root field name, root field count, root-level fragment
// spreads (`...`), inline string/number literals in root field arguments, and
// the structured argument-path -> $var bindings for root field arguments (V030-P1-05).
func scanRootSelectionSet(toks []gqlToken, start int) (rootFieldName string, fieldCount int, hasFragment bool, hasInlineLiteral bool, referencedVars map[string]struct{}, argBindings map[string]string, nextPos int, err error) {
	if start >= len(toks) || toks[start].kind != gqlTokPunct || toks[start].val != "{" {
		return "", 0, false, false, nil, nil, start, errors.New("policy: expected '{' in GraphQL selection set")
	}
	referencedVars = make(map[string]struct{})
	argBindings = make(map[string]string)
	pos := start + 1
	for pos < len(toks) {
		t := toks[pos]
		if t.kind == gqlTokPunct && t.val == "}" {
			if fieldCount == 0 && !hasFragment {
				return "", 0, false, false, nil, nil, pos + 1, errors.New("policy: empty GraphQL selection set")
			}
			return rootFieldName, fieldCount, hasFragment, hasInlineLiteral, referencedVars, argBindings, pos + 1, nil
		}
		// Fragment spread (...FragName) or inline fragment (... on Type { ... } or ... { ... }).
		if t.kind == gqlTokPunct && t.val == "..." {
			hasFragment = true
			pos++
			if pos < len(toks) && toks[pos].kind == gqlTokName {
				if toks[pos].val == "on" {
					pos++
					if pos >= len(toks) || toks[pos].kind != gqlTokName {
						return "", 0, true, hasInlineLiteral, referencedVars, argBindings, pos, errors.New("policy: expected type name after '... on' in GraphQL")
					}
					pos++
				} else {
					pos++
				}
			}
			pos, err = skipDirectives(toks, pos)
			if err != nil {
				return "", 0, true, hasInlineLiteral, referencedVars, argBindings, pos, err
			}
			if pos < len(toks) && toks[pos].kind == gqlTokPunct && toks[pos].val == "{" {
				pos, err = skipBalanced(toks, pos, "{", "}")
				if err != nil {
					return "", 0, true, hasInlineLiteral, referencedVars, argBindings, pos, err
				}
			}
			continue
		}
		// Field selection: [alias :] name [(args)] [@directives] [{ subselection }]
		if t.kind != gqlTokName {
			return "", 0, hasFragment, hasInlineLiteral, referencedVars, argBindings, pos, fmt.Errorf("policy: unexpected token %q in GraphQL selection set", t.val)
		}
		fieldName := t.val
		fieldCount++
		pos++
		// Optional alias: alias : realFieldName
		if pos < len(toks) && toks[pos].kind == gqlTokPunct && toks[pos].val == ":" {
			pos++
			if pos >= len(toks) || toks[pos].kind != gqlTokName {
				return "", 0, hasFragment, hasInlineLiteral, referencedVars, argBindings, pos, errors.New("policy: expected field name after ':' alias in GraphQL")
			}
			fieldName = toks[pos].val
			pos++
		}
		if fieldCount == 1 {
			rootFieldName = fieldName
		} else {
			rootFieldName = ""
		}
		// Optional arguments (...)
		if pos < len(toks) && toks[pos].kind == gqlTokPunct && toks[pos].val == "(" {
			argLit, nextArgPos, argErr := parseGraphQLArguments(toks, pos, referencedVars, argBindings, fieldCount == 1)
			if argErr != nil {
				return "", 0, hasFragment, hasInlineLiteral, referencedVars, argBindings, pos, argErr
			}
			if argLit {
				hasInlineLiteral = true
			}
			pos = nextArgPos
		}
		// Optional directives
		pos, err = skipDirectives(toks, pos)
		if err != nil {
			return "", 0, hasFragment, hasInlineLiteral, referencedVars, argBindings, pos, err
		}
		// Optional nested selection set { ... }
		if pos < len(toks) && toks[pos].kind == gqlTokPunct && toks[pos].val == "{" {
			pos, err = skipBalanced(toks, pos, "{", "}")
			if err != nil {
				return "", 0, hasFragment, hasInlineLiteral, referencedVars, argBindings, pos, err
			}
		}
	}
	return "", 0, hasFragment, hasInlineLiteral, referencedVars, argBindings, pos, errors.New("policy: unterminated GraphQL selection set")
}

// parseGraphQLArguments strictly parses a root field's `(arg: val, ...)` list,
// rejecting duplicate argument names or duplicate input-object field names,
// flagging inline string/number literals at any nesting depth, and populating
// argBindings (dotted argument path -> $var name) and referencedVars (V030-P1-05).
func parseGraphQLArguments(toks []gqlToken, start int, referencedVars map[string]struct{}, argBindings map[string]string, recordBindings bool) (hasLiteral bool, nextPos int, err error) {
	if start >= len(toks) || toks[start].kind != gqlTokPunct || toks[start].val != "(" {
		return false, start, errors.New("policy: expected '(' starting GraphQL arguments")
	}
	pos := start + 1
	seenArgs := make(map[string]struct{})
	for pos < len(toks) {
		if toks[pos].kind == gqlTokPunct && toks[pos].val == ")" {
			return hasLiteral, pos + 1, nil
		}
		if toks[pos].kind != gqlTokName {
			return false, pos, fmt.Errorf("policy: expected argument name in GraphQL arguments, got %q", toks[pos].val)
		}
		argName := toks[pos].val
		if _, dup := seenArgs[argName]; dup {
			return false, pos, fmt.Errorf("policy: duplicate GraphQL argument %q", argName)
		}
		seenArgs[argName] = struct{}{}
		pos++
		if pos >= len(toks) || toks[pos].kind != gqlTokPunct || toks[pos].val != ":" {
			return false, pos, fmt.Errorf("policy: expected ':' after GraphQL argument %q", argName)
		}
		pos++
		lit, nextValPos, verr := parseGraphQLArgValue(toks, pos, argName, referencedVars, argBindings, recordBindings, false)
		if verr != nil {
			return false, pos, verr
		}
		if lit {
			hasLiteral = true
		}
		pos = nextValPos
	}
	return false, pos, errors.New("policy: unterminated GraphQL argument list")
}

func parseGraphQLArgValue(toks []gqlToken, pos int, argPath string, referencedVars map[string]struct{}, argBindings map[string]string, recordBindings bool, inList bool) (hasLiteral bool, nextPos int, err error) {
	if pos >= len(toks) {
		return false, pos, errors.New("policy: unexpected EOF in GraphQL argument value")
	}
	t := toks[pos]
	switch t.kind {
	case gqlTokString, gqlTokNumber:
		return true, pos + 1, nil
	case gqlTokName:
		// Enum, true, false, null
		return false, pos + 1, nil
	case gqlTokPunct:
		switch t.val {
		case "$":
			if pos+1 >= len(toks) || toks[pos+1].kind != gqlTokName {
				return false, pos, errors.New("policy: expected variable name after '$' in GraphQL argument")
			}
			varName := toks[pos+1].val
			referencedVars[varName] = struct{}{}
			if recordBindings && !inList && argPath != "" {
				argBindings[argPath] = varName
			}
			return false, pos + 2, nil
		case "{":
			pos++
			seenFields := make(map[string]struct{})
			for pos < len(toks) {
				if toks[pos].kind == gqlTokPunct && toks[pos].val == "}" {
					return hasLiteral, pos + 1, nil
				}
				if toks[pos].kind != gqlTokName {
					return false, pos, fmt.Errorf("policy: expected input object field name in GraphQL, got %q", toks[pos].val)
				}
				fname := toks[pos].val
				if _, dup := seenFields[fname]; dup {
					return false, pos, fmt.Errorf("policy: duplicate GraphQL input object field %q", fname)
				}
				seenFields[fname] = struct{}{}
				pos++
				if pos >= len(toks) || toks[pos].kind != gqlTokPunct || toks[pos].val != ":" {
					return false, pos, fmt.Errorf("policy: expected ':' after GraphQL input field %q", fname)
				}
				pos++
				childPath := fname
				if argPath != "" {
					childPath = argPath + "." + fname
				}
				lit, nextFieldPos, ferr := parseGraphQLArgValue(toks, pos, childPath, referencedVars, argBindings, recordBindings, inList)
				if ferr != nil {
					return false, pos, ferr
				}
				if lit {
					hasLiteral = true
				}
				pos = nextFieldPos
			}
			return false, pos, errors.New("policy: unterminated GraphQL input object")
		case "[":
			pos++
			for pos < len(toks) {
				if toks[pos].kind == gqlTokPunct && toks[pos].val == "]" {
					return hasLiteral, pos + 1, nil
				}
				lit, nextElemPos, eerr := parseGraphQLArgValue(toks, pos, "", referencedVars, argBindings, false, true)
				if eerr != nil {
					return false, pos, eerr
				}
				if lit {
					hasLiteral = true
				}
				pos = nextElemPos
			}
			return false, pos, errors.New("policy: unterminated GraphQL list value")
		}
	}
	return false, pos, fmt.Errorf("policy: unexpected token %q in GraphQL argument value", t.val)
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
