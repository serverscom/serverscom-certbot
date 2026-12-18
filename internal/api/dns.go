package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

type dnsRecord struct {
	ID       string `json:"id"`
	DomainID string `json:"domain_id"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Data     string `json:"data"`
}

type txtChallenge struct {
	domainID, name, value string
}

func (q txtChallenge) path() string {
	return "/dns/domains/" + q.domainID + "/records"
}

func (q txtChallenge) matches(r dnsRecord) bool {
	return r.DomainID == q.domainID && r.Type == "TXT" && r.Data == q.value &&
		strings.EqualFold(strings.TrimSuffix(r.Name, "."), q.name)
}

var challengeOwner = regexp.MustCompile(`^_acme-challenge([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

func (c *Client) challenge(ctx context.Context, zone, fqdn, value string) (txtChallenge, error) {
	zone = strings.ToLower(strings.TrimSuffix(zone, "."))
	fqdn = strings.ToLower(strings.TrimSuffix(fqdn, "."))
	if zone == "" || value == "" || len(fqdn) > 253 || !challengeOwner.MatchString(fqdn) ||
		(fqdn != zone && !strings.HasSuffix(fqdn, "."+zone)) {
		return txtChallenge{}, errors.New("expected a DNS-01 challenge inside the requested zone")
	}
	id, err := c.FindDomain(ctx, zone)
	if err != nil {
		return txtChallenge{}, err
	}
	return txtChallenge{id, fqdn, value}, nil
}

// PresentTXT adds only the requested challenge, preserving other TXT values at
// the same owner name (for instance apex and wildcard validations).
func (c *Client) PresentTXT(ctx context.Context, zone, fqdn, value string) error {
	q, err := c.challenge(ctx, zone, fqdn, value)
	if err != nil {
		return err
	}
	ids, err := c.challengeIDs(ctx, q)
	if err != nil || len(ids) != 0 {
		return err
	}
	body, err := json.Marshal(map[string]any{"name": q.name, "type": "TXT", "data": q.value, "ttl": 300})
	if err != nil {
		return err
	}
	var record dnsRecord
	_, err = c.request(ctx, http.MethodPost, q.path(), nil, bytes.NewReader(body), &record)
	if errors.Is(err, statusError(http.StatusConflict)) {
		// A different worker may have added the same challenge after the GET.
		if ids, checkErr := c.challengeIDs(ctx, q); checkErr == nil && len(ids) != 0 {
			return nil
		}
	}
	if err != nil {
		return err
	}
	if !q.matches(record) || !validID.MatchString(record.ID) {
		return errors.New("unexpected DNS record in create response")
	}
	return nil
}

// CleanUpTXT deletes only records matching this challenge's zone, owner and
// exact value. Collect all IDs before deleting to avoid shifting page offsets.
func (c *Client) CleanUpTXT(ctx context.Context, zone, fqdn, value string) error {
	q, err := c.challenge(ctx, zone, fqdn, value)
	if err != nil {
		return err
	}
	ids, err := c.challengeIDs(ctx, q)
	if err != nil {
		return err
	}
	for _, id := range ids {
		_, err := c.request(ctx, http.MethodDelete, q.path()+"/"+id, nil, nil, nil)
		if err != nil && !errors.Is(err, statusError(http.StatusNotFound)) {
			return err
		}
	}
	return nil
}

func (c *Client) challengeIDs(ctx context.Context, q txtChallenge) ([]string, error) {
	const pageSize = 100
	query := url.Values{"type": {"TXT"}, "per_page": {strconv.Itoa(pageSize)}}
	var ids []string
	fetched := 0
	for page := 1; page <= maxPages; page++ {
		query.Set("page", strconv.Itoa(page))
		var records []dnsRecord
		headers, err := c.request(ctx, http.MethodGet, q.path(), query, nil, &records)
		if err != nil {
			return nil, err
		}
		for _, record := range records {
			if !q.matches(record) {
				continue
			}
			if !validID.MatchString(record.ID) {
				return nil, errors.New("invalid or missing DNS record ID")
			}
			ids = append(ids, record.ID)
		}
		fetched += len(records)
		if raw := headers.Get("X-Total"); raw != "" {
			total, err := strconv.Atoi(raw)
			if err != nil || total < fetched || total > fetched && len(records) == 0 {
				return nil, errors.New("inconsistent DNS record pagination")
			}
			if total == fetched {
				return ids, nil
			}
		} else if len(records) < pageSize {
			return ids, nil
		}
	}
	return nil, errors.New("too many DNS record pages")
}
