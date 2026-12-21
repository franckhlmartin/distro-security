package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

const CISAKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

type KEVEntry struct {
	CVEID         string `json:"cveID"`
	VendorProject string `json:"vendorProject"`
	Product       string `json:"product"`
	DateAdded     string `json:"dateAdded"`
}

type kevCatalog struct {
	CatalogVersion  string     `json:"catalogVersion"`
	Vulnerabilities []KEVEntry `json:"vulnerabilities"`
}

// FetchKEV downloads and parses the CISA Known Exploited Vulnerabilities catalog.
func FetchKEV(ctx context.Context, c *Client, url string) (map[string]KEVEntry, string, error) {
	if url == "" {
		url = CISAKEVURL
	}
	res, err := c.Get(ctx, url, time.Second)
	if err != nil {
		return nil, "", fmt.Errorf("fetch KEV: %w", err)
	}
	var cat kevCatalog
	if err := json.Unmarshal(res.Body, &cat); err != nil {
		return nil, "", fmt.Errorf("parse KEV: %w", err)
	}
	out := make(map[string]KEVEntry, len(cat.Vulnerabilities))
	for _, v := range cat.Vulnerabilities {
		if v.CVEID != "" {
			out[v.CVEID] = v
		}
	}
	return out, cat.CatalogVersion, nil
}
