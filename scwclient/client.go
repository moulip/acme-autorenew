package scwclient

import (
	"fmt"
	"strings"

	"github.com/moulip/acme-autorenew/dnsprovider"

	domain "github.com/scaleway/scaleway-sdk-go/api/domain/v2beta1"
	"github.com/scaleway/scaleway-sdk-go/scw"
)

type ScwClient struct {
	domainAPI *domain.API
}

const DefaultTTL = 1800

func NewClient(accesskey, secretkey string) (*ScwClient, error) {
	client, err := scw.NewClient(
		scw.WithAuth(accesskey, secretkey),
	)
	if err != nil {
		return nil, fmt.Errorf("error building SCW Api client: %w", err)
	}
	apiClient := domain.NewAPI(client)

	return &ScwClient{
		domainAPI: apiClient,
	}, nil
}

func (c *ScwClient) GetZoneRecords(zoneName string) ([]*domain.Record, error) {

	recordsReq := domain.ListDNSZoneRecordsRequest{
		DNSZone: zoneName,
	}

	recordsRes, err := c.domainAPI.ListDNSZoneRecords(&recordsReq, scw.WithAllPages())
	if err != nil {
		return nil, fmt.Errorf("error getting existing records: %w", err)
	}

	return recordsRes.Records, nil
}

func (c *ScwClient) AddRecord(zoneName, recordName, recordData string) (dnsprovider.DelRecordFunc, error) {
	relativeName := recordName
	zoneSuffix := "." + zoneName

	if strings.HasSuffix(recordName, zoneSuffix) {
		relativeName = strings.TrimSuffix(recordName, zoneSuffix)
	}

	record := &domain.Record{
		Name: relativeName,
		Type: domain.RecordTypeTXT,
		Data: recordData,
		TTL:  60,
	}

	addRecord := &domain.RecordChangeAdd{
		Records: []*domain.Record{record},
	}
	change := &domain.RecordChange{
		Add: addRecord,
	}
	req := &domain.UpdateDNSZoneRecordsRequest{
		DNSZone: zoneName,
		Changes: []*domain.RecordChange{change},
	}

	_, err := c.domainAPI.UpdateDNSZoneRecords(req)
	if err != nil {
		return nil, fmt.Errorf("error creating new record %s: %w", zoneName, err)
	}

	cleanup := func() error {
		return c.deleteZoneRecord(zoneName, relativeName, recordData)
	}

	return cleanup, nil
}

func (c *ScwClient) deleteZoneRecord(zoneName, recordName, recordData string) error {
	record := &domain.RecordIdentifier{
		Name: recordName,
		Type: domain.RecordTypeTXT,
		Data: &recordData,
		TTL:  scw.Uint32Ptr(DefaultTTL),
	}

	delRecord := &domain.RecordChangeDelete{
		IDFields: record,
	}
	change := &domain.RecordChange{
		Delete: delRecord,
	}
	req := &domain.UpdateDNSZoneRecordsRequest{
		DNSZone: zoneName,
		Changes: []*domain.RecordChange{change},
	}
	_, err := c.domainAPI.UpdateDNSZoneRecords(req)
	if err != nil {
		return fmt.Errorf("error deleting new record %s: %w", zoneName, err)
	}
	return nil
}
