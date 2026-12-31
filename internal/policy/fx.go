package policy

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
)

// FXRate represents a strictly positive exact decimal exchange rate (Numerator / Denominator)
// parsed without float64 so multi-currency conversions are deterministic and never round down.
type FXRate struct {
	Raw         string
	Numerator   int64
	Denominator int64
}

// ParseFXRate strictly parses a positive decimal rate string (e.g. "1", "1.10", "0.0067")
// into exact integer Numerator / Denominator (power-of-10 denominator, zero float64).
func ParseFXRate(raw string) (FXRate, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return FXRate{}, errors.New("policy: empty FX rate")
	}
	if strings.HasPrefix(s, "-") || strings.HasPrefix(s, "+") {
		return FXRate{}, fmt.Errorf("policy: signed FX rate %q is not allowed", raw)
	}
	if strings.ContainsAny(s, "eE") {
		return FXRate{}, fmt.Errorf("policy: scientific notation FX rate %q is not allowed", raw)
	}
	parts := strings.Split(s, ".")
	if len(parts) > 2 {
		return FXRate{}, fmt.Errorf("policy: malformed FX rate %q", raw)
	}
	wholeStr := parts[0]
	fracStr := ""
	if len(parts) == 2 {
		fracStr = parts[1]
	}
	if wholeStr == "" && fracStr == "" {
		return FXRate{}, fmt.Errorf("policy: malformed FX rate %q", raw)
	}
	if wholeStr == "" {
		wholeStr = "0"
	}
	for _, ch := range wholeStr {
		if ch < '0' || ch > '9' {
			return FXRate{}, fmt.Errorf("policy: non-digit in FX rate %q", raw)
		}
	}
	for _, ch := range fracStr {
		if ch < '0' || ch > '9' {
			return FXRate{}, fmt.Errorf("policy: non-digit in FX rate %q", raw)
		}
	}
	fracStr = strings.TrimRight(fracStr, "0")
	if len(fracStr) > 9 {
		return FXRate{}, fmt.Errorf("policy: FX rate %q exceeds maximum 9 fractional digits", raw)
	}
	den := pow10Int64(len(fracStr))
	combined := strings.TrimLeft(wholeStr+fracStr, "0")
	if combined == "" {
		return FXRate{}, fmt.Errorf("policy: FX rate %q must be strictly positive", raw)
	}
	num, err := strconv.ParseInt(combined, 10, 64)
	if err != nil || num <= 0 {
		return FXRate{}, fmt.Errorf("policy: FX rate %q overflow or non-positive", raw)
	}
	return FXRate{
		Raw:         s,
		Numerator:   num,
		Denominator: den,
	}, nil
}

// IsExactOne reports whether the FX rate equals exact 1.
func (r FXRate) IsExactOne() bool {
	return r.Denominator > 0 && r.Numerator == r.Denominator
}

// ConvertToBaseMinorCeil converts amountMinor using exact arbitrary-precision
// rational arithmetic with conservative ceiling rounding:
//
//	ceil(amountMinor * Numerator / Denominator)
//
// Ceiling rounding guarantees foreign micro-transfers never round down to 0
// minor units to evade auto_allow_max or rolling daily_limit caps. Returns
// ErrAmountOverflow if the resulting value exceeds math.MaxInt64.
func (r FXRate) ConvertToBaseMinorCeil(amountMinor int64) (int64, error) {
	if amountMinor < 0 {
		return 0, fmt.Errorf("policy: cannot convert negative amount %d", amountMinor)
	}
	if amountMinor == 0 {
		return 0, nil
	}
	if r.Numerator <= 0 || r.Denominator <= 0 {
		return 0, errors.New("policy: invalid uninitialized FX rate")
	}
	if r.Numerator == r.Denominator {
		return amountMinor, nil
	}

	prod := new(big.Int).Mul(big.NewInt(amountMinor), big.NewInt(r.Numerator))
	den := big.NewInt(r.Denominator)
	q, rem := new(big.Int).QuoRem(prod, den, new(big.Int))
	if rem.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	if !q.IsInt64() {
		return 0, ErrAmountOverflow
	}
	res := q.Int64()
	if res < 0 || res > math.MaxInt64 {
		return 0, ErrAmountOverflow
	}
	return res, nil
}
