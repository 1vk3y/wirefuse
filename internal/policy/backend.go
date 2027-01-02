package policy

// StateBackend abstracts durable spend-cap, velocity, and ledger-schema state
// storage. The default Apache-2.0 implementation is the local exclusively
// locked WAL-backed *StateStore; distributed HA backends (e.g. Redis or
// PostgreSQL) implement this interface without changing policy.Engine or the
// proxy pipeline.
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
	if st, ok := b.(*StateStore); ok && st == nil {
		return true
	}
	return false
}
