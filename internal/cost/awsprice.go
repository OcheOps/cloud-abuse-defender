package cost

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// maxPriceListBytes bounds one "aws pricing get-products" output file.
const maxPriceListBytes = 256 << 20

// PriceListFilter lists the product attributes an EC2 on-demand price must
// have to be imported. The defaults match a plain Linux instance on shared
// hardware, which is what an attacker launching instances usually gets.
var PriceListFilter = map[string]string{
	"operatingSystem": "Linux",
	"tenancy":         "Shared",
	"preInstalledSw":  "NA",
	"capacitystatus":  "Used",
}

// PriceListImport is the result of reading AWS Price List output.
type PriceListImport struct {
	Regions map[string]map[string]float64
	// Skipped counts products that were read but did not match the filter,
	// had no on-demand hourly USD price, or had a zero price.
	Skipped int
}

type priceListProduct struct {
	Product struct {
		ProductFamily string            `json:"productFamily"`
		Attributes    map[string]string `json:"attributes"`
	} `json:"product"`
	Terms struct {
		OnDemand map[string]struct {
			PriceDimensions map[string]struct {
				Unit         string            `json:"unit"`
				PricePerUnit map[string]string `json:"pricePerUnit"`
			} `json:"priceDimensions"`
		} `json:"OnDemand"`
	} `json:"terms"`
}

// ImportEC2PriceList reads the JSON printed by
//
//	aws pricing get-products --service-code AmazonEC2 ...
//
// and merges hourly on-demand USD prices into imp. Each output file is
// {"PriceList": ["<product JSON>", ...]}; the product documents are strings.
// Two different prices for the same region and instance type mean the
// filter was not narrow enough, which is an error rather than a guess.
func ImportEC2PriceList(r io.Reader, imp *PriceListImport) error {
	if imp.Regions == nil {
		imp.Regions = map[string]map[string]float64{}
	}
	var doc struct {
		PriceList *[]string `json:"PriceList"`
		NextToken string    `json:"NextToken"`
	}
	limited := &io.LimitedReader{R: r, N: maxPriceListBytes + 1}
	if err := json.NewDecoder(limited).Decode(&doc); err != nil {
		if limited.N <= 0 {
			return invalid("price list exceeds %d bytes", maxPriceListBytes)
		}
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	switch {
	case doc.PriceList == nil:
		return invalid(`missing "PriceList"; pass the output of "aws pricing get-products"`)
	case doc.NextToken != "":
		return invalid("the price list is incomplete (NextToken present); let the AWS CLI paginate, without --max-items")
	}
	for i, raw := range *doc.PriceList {
		var p priceListProduct
		if err := json.Unmarshal([]byte(raw), &p); err != nil {
			return invalid("price list item %d is not valid JSON: %v", i, err)
		}
		attrs := p.Product.Attributes
		region, typ := attrs["regionCode"], attrs["instanceType"]
		match := region != "" && typ != "" && strings.HasPrefix(p.Product.ProductFamily, "Compute Instance")
		for k, v := range PriceListFilter {
			match = match && attrs[k] == v
		}
		if !match {
			imp.Skipped++
			continue
		}
		price, ok, err := hourlyUSD(p)
		if err != nil {
			return invalid("%s in %s: %v", typ, region, err)
		}
		if !ok || price == 0 {
			imp.Skipped++
			continue
		}
		if imp.Regions[region] == nil {
			imp.Regions[region] = map[string]float64{}
		}
		if prev, seen := imp.Regions[region][typ]; seen && prev != price {
			return invalid("%s in %s has two on-demand prices (%v and %v); narrow the get-products filters", typ, region, prev, price)
		}
		imp.Regions[region][typ] = price
	}
	return nil
}

// hourlyUSD returns the single hourly on-demand USD price of a product.
func hourlyUSD(p priceListProduct) (float64, bool, error) {
	var prices []float64
	for _, term := range p.Terms.OnDemand {
		for _, dim := range term.PriceDimensions {
			if dim.Unit != "Hrs" && dim.Unit != "Hours" {
				continue
			}
			usd, ok := dim.PricePerUnit["USD"]
			if !ok {
				continue
			}
			v, err := strconv.ParseFloat(usd, 64)
			if err != nil || !validRate(v) {
				return 0, false, fmt.Errorf("price %q is not a valid amount", usd)
			}
			prices = append(prices, v)
		}
	}
	if len(prices) == 0 {
		return 0, false, nil
	}
	sort.Float64s(prices)
	if prices[0] != prices[len(prices)-1] {
		return 0, false, fmt.Errorf("several hourly on-demand prices (%v)", prices)
	}
	return prices[0], true, nil
}
