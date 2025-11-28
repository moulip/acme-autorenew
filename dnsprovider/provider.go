package dnsprovider

type DelRecordFunc func() error

type DnsProvider interface {
	AddRecord(zoneName, recordName, recordData string) (DelRecordFunc, error)
}
