package audit

import "errors"

// AuditExporter is the fail-closed audit sink interface used by the proxy
// pipeline, HITL gate, and CLI lifecycle. The default Apache-2.0
// implementation is the tamper-evident local SHA-256 JSONL *ChainLogger;
// enterprise SIEM or WORM compliance exporters implement or wrap this
// interface (for example, via MultiExporter).
type AuditExporter interface {
	Record(ev Event) (Event, error)
	HasMigrationAudit(migrationID string) bool
	Head() (seq uint64, hash string)
	BrokenErr() error
	Close() error
}

var _ AuditExporter = (*ChainLogger)(nil)

// MultiExporter fans out audit events from an authoritative Primary exporter
// (typically the local SHA-256 *ChainLogger) to one or more Secondary
// exporters (such as an enterprise SIEM or WORM sink).
//
// Primary is always recorded first so the tamper-evident sequence/hash chain
// is established before forwarding. When FailClosedSecondary is true, any
// secondary Record error is returned (halting the pipeline fail-closed); when
// false, secondary failures are passed to OnSecondaryError (if set) while
// preserving Primary durability.
type MultiExporter struct {
	Primary             AuditExporter
	Secondaries         []AuditExporter
	FailClosedSecondary bool
	OnSecondaryError    func(idx int, ev Event, err error)
}

var _ AuditExporter = (*MultiExporter)(nil)

func (m *MultiExporter) Record(ev Event) (Event, error) {
	if m == nil || m.Primary == nil {
		return Event{}, errors.New("audit: MultiExporter missing primary exporter")
	}
	recorded, err := m.Primary.Record(ev)
	if err != nil {
		return Event{}, err
	}
	var secErrs []error
	for i, sec := range m.Secondaries {
		if sec == nil {
			continue
		}
		if _, serr := sec.Record(recorded); serr != nil {
			if m.OnSecondaryError != nil {
				m.OnSecondaryError(i, recorded, serr)
			}
			if m.FailClosedSecondary {
				secErrs = append(secErrs, serr)
			}
		}
	}
	if len(secErrs) > 0 {
		return recorded, errors.Join(secErrs...)
	}
	return recorded, nil
}

func (m *MultiExporter) HasMigrationAudit(migrationID string) bool {
	if m == nil || m.Primary == nil {
		return false
	}
	return m.Primary.HasMigrationAudit(migrationID)
}

func (m *MultiExporter) Head() (uint64, string) {
	if m == nil || m.Primary == nil {
		return 0, GenesisHash
	}
	return m.Primary.Head()
}

func (m *MultiExporter) BrokenErr() error {
	if m == nil || m.Primary == nil {
		return nil
	}
	if err := m.Primary.BrokenErr(); err != nil {
		return err
	}
	if m.FailClosedSecondary {
		for _, sec := range m.Secondaries {
			if sec != nil {
				if err := sec.BrokenErr(); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (m *MultiExporter) Close() error {
	if m == nil {
		return nil
	}
	var errs []error
	if m.Primary != nil {
		if err := m.Primary.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	for _, sec := range m.Secondaries {
		if sec != nil {
			if err := sec.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}
