package policy

import "reflect"

// StateBackend abstracts durable spend-cap, velocity, and ledger-schema state
// storage. The default Apache-2.0 implementation is the local exclusively
// locked WAL-backed *StateStore; distributed HA backends (e.g. Redis or
// PostgreSQL) implement this interface without changing policy.Engine or the
// proxy pipeline.
//
// Contract invariants:
//   - ReserveDailySpendWithUnit MUST return a non-empty, trackable resID
//     whenever amountMinor > 0 and allowed == true with err == nil so the proxy
//     pipeline can durably transition the entry to DISPATCHING/COMMITTED/UNKNOWN
//     or release it on pre-dispatch rejection.
type StateBackend interface {
	CheckAndRecordVelocity(service string, maxPerMin int) (allowed bool, err error)
	ReserveDailySpendWithUnit(service, requestID, unit string, amountMinor, dailyLimit int64) (resID string, dailyAfter int64, allowed bool, err error)
	MarkDispatched(service, reservationID string) error
	MarkCommitted(service, reservationID string) error
	MarkUnknown(service, reservationID string) error
	ReleaseSpend(service, reservationID string) error
	CheckSpecsCompatibility(specs map[string]ServiceLedgerSpec, legacyKnownUnits map[string]string) error
	BindEnforcedSpecs(specs map[string]ServiceLedgerSpec) error
	DailySpendSnapshot(service string) int64
	ActiveSpendSnapshots() map[string]int64
	CheckWritable() error
	BrokenErr() error
	Close() error
}

var _ StateBackend = (*StateStore)(nil)

func isNilStateBackend(b StateBackend) bool {
	if b == nil {
		return true
	}
	v := reflect.ValueOf(b)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Func, reflect.Slice, reflect.Map, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}
