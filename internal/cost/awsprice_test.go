package cost

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// product builds one item of "aws pricing get-products" output, which is a
// JSON document encoded as a string.
func product(region, typ, os, usd string, extra map[string]string) string {
	attrs := map[string]string{"instanceType": typ, "regionCode": region, "operatingSystem": os,
		"tenancy": "Shared", "preInstalledSw": "NA", "capacitystatus": "Used"}
	for k, v := range extra {
		attrs[k] = v
	}
	p := map[string]any{
		"product": map[string]any{"productFamily": "Compute Instance", "attributes": attrs},
		"terms": map[string]any{
			"OnDemand": map[string]any{"SKU.T1": map[string]any{"priceDimensions": map[string]any{
				"SKU.T1.R1": map[string]any{"unit": "Hrs", "pricePerUnit": map[string]string{"USD": usd}},
			}}},
			"Reserved": map[string]any{"SKU.T2": map[string]any{"priceDimensions": map[string]any{
				"SKU.T2.R1": map[string]any{"unit": "Hrs", "pricePerUnit": map[string]string{"USD": "0.1"}},
			}}},
		},
	}
	raw, _ := json.Marshal(p)
	return string(raw)
}

func priceList(items ...string) string {
	raw, _ := json.Marshal(map[string]any{"FormatVersion": "aws_v1", "PriceList": items})
	return string(raw)
}

func TestImportEC2PriceList(t *testing.T) {
	var imp PriceListImport
	doc := priceList(
		product("us-east-1", "g5.xlarge", "Linux", "1.0060000000", nil),
		product("us-east-1", "p4d.24xlarge", "Linux", "32.7726000000", nil),
		product("us-east-1", "g5.xlarge", "Windows", "1.1900000000", nil),                                     // other OS
		product("us-east-1", "g5.xlarge", "Linux", "1.0060000000", map[string]string{"tenancy": "Dedicated"}), // dedicated
		product("us-east-1", "t3.micro", "Linux", "0.0000000000", nil),                                        // zero price
	)
	if err := ImportEC2PriceList(strings.NewReader(doc), &imp); err != nil {
		t.Fatal(err)
	}
	// A second file (another region) merges in.
	if err := ImportEC2PriceList(strings.NewReader(priceList(product("eu-west-1", "g5.xlarge", "Linux", "1.123", nil))), &imp); err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]float64{"us-east-1": {"g5.xlarge": 1.006, "p4d.24xlarge": 32.7726}, "eu-west-1": {"g5.xlarge": 1.123}}
	for region, types := range want {
		for typ, price := range types {
			if got := imp.Regions[region][typ]; !approx(got, price) {
				t.Errorf("%s %s: %v, want %v", region, typ, got, price)
			}
		}
	}
	if len(imp.Regions["us-east-1"]) != 2 || imp.Skipped != 3 {
		t.Fatalf("regions %+v skipped %d", imp.Regions, imp.Skipped)
	}
	// The import result passes the pricing table checks.
	table := EC2PricingTable{Version: "v", Provider: "aws-ec2", Currency: "USD", EffectiveDate: t0, Regions: imp.Regions}
	if err := table.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestImportEC2PriceListRejects(t *testing.T) {
	conflict := priceList(product("us-east-1", "g5.xlarge", "Linux", "1.0", nil), product("us-east-1", "g5.xlarge", "Linux", "2.0", nil))
	for name, tc := range map[string]struct{ doc, want string }{
		"not json":       {`nope`, "invalid"},
		"no price list":  {`{"FormatVersion":"aws_v1"}`, "missing"},
		"next token":     {`{"PriceList":[],"NextToken":"abc"}`, "incomplete"},
		"bad item":       {`{"PriceList":["{not json"]}`, "not valid JSON"},
		"conflict":       {conflict, "two on-demand prices"},
		"bad amount":     {priceList(product("us-east-1", "g5.xlarge", "Linux", "lots", nil)), "not a valid amount"},
		"negative price": {priceList(product("us-east-1", "g5.xlarge", "Linux", "-1", nil)), "not a valid amount"},
	} {
		t.Run(name, func(t *testing.T) {
			var imp PriceListImport
			err := ImportEC2PriceList(strings.NewReader(tc.doc), &imp)
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestHourlyUSDIgnoresOtherUnits(t *testing.T) {
	var p priceListProduct
	raw := `{"terms":{"OnDemand":{"a":{"priceDimensions":{"x":{"unit":"Quantity","pricePerUnit":{"USD":"500"}},"y":{"unit":"Hrs","pricePerUnit":{"EUR":"1"}}}}}}}`
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := hourlyUSD(p); ok || err != nil {
		t.Fatalf("no hourly USD price expected: %v %v", ok, err)
	}
	raw = `{"terms":{"OnDemand":{"a":{"priceDimensions":{"x":{"unit":"Hrs","pricePerUnit":{"USD":"1"}},"y":{"unit":"Hrs","pricePerUnit":{"USD":"2"}}}}}}}`
	json.Unmarshal([]byte(raw), &p)
	if _, _, err := hourlyUSD(p); err == nil {
		t.Fatal("two different hourly prices must be an error")
	}
}
