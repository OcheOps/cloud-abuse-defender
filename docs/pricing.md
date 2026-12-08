# Cost forecasts and pricing tables

Cloud Abuse Defender turns suspicious activity into a projected cost: an hourly
rate multiplied by the forecast horizon (`-hours`, default 24). The rate comes
from one or more of:

- an EC2 pricing table, which prices the instances each finding launched
  (`-ec2-pricing`);
- a Bedrock token usage observation priced with a Bedrock pricing table
  (`-usage` with `-pricing`);
- a number you give it (`-hourly-rate`), for simulations.

When more than one is given, the rates are added. A forecast it can't trust
(stale prices, an instance type or model missing from the table, too short an
observation) makes the policy decision **alert-only**, never containment.

The tables in `examples/` hold **made-up prices**. Use one of the methods below
to build real ones before trusting any cost figure.

## Build an EC2 pricing table from AWS

`cad pricing-import` converts the output of the AWS Price List API, so the
prices come from AWS, not from someone typing them in. It needs the read-only
`pricing:GetProducts` permission in your AWS CLI. The Price List API is only
served from a few regions, so always call it with `--region us-east-1`; the
region you want prices *for* is a filter.

```sh
for r in us-east-1 us-west-2 eu-west-1; do
  aws pricing get-products --region us-east-1 --service-code AmazonEC2 \
    --filters Type=TERM_MATCH,Field=regionCode,Value=$r \
              Type=TERM_MATCH,Field=operatingSystem,Value=Linux \
              Type=TERM_MATCH,Field=tenancy,Value=Shared \
              Type=TERM_MATCH,Field=preInstalledSw,Value=NA \
              Type=TERM_MATCH,Field=capacitystatus,Value=Used \
    --output json > "ec2-$r.json"
done
cad pricing-import -file ec2-us-east-1.json -file ec2-us-west-2.json -file ec2-eu-west-1.json > ec2-pricing.json
```

- Include **every region you use, and regions you don't**: attackers often
  launch in regions you never touch, and a launch in a region missing from the
  table makes the forecast unreliable (alert-only) rather than priced.
- Only on-demand Linux prices on shared hardware are imported; other products
  are counted and skipped. Two different prices for one instance type in one
  region stop the import instead of guessing.
- Let the AWS CLI paginate (don't pass `--max-items`); output with a
  `NextToken` is rejected as incomplete.
- The table's version defaults to `aws-ec2-<today>`; set your own with
  `-version`.

`pricing-import` has been tested against the documented Price List format, not
yet against live AWS output. If it rejects a real file, the error names the
product and the reason.

### Keep it current

Prices change, and a table older than `-max-pricing-age` (default 30 days)
makes every forecast alert-only, on purpose. Rebuild it monthly, for example
from a scheduled job that runs the commands above and replaces
`/etc/cad/ec2-pricing.json`. The version string is recorded with every finding
in the evidence log, so you can always tell which prices a decision used.

## Simulate a decision

```sh
cad -hourly-rate 25 -hours 24 -threshold 100 -confidence 90
```

This is a **simulation**, not a live billing feed. It prints a JSON decision and never calls cloud APIs or terminates anything. Default response mode is alert-only; `-allow-containment` opts into a *recommendation* only, not execution. `-threshold` and `-min-confidence` must be greater than zero, so neither gate can be disabled by accident.

## Estimate the rate from Bedrock usage

Instead of supplying `-hourly-rate` by hand, give the CLI a token-usage observation and a versioned pricing table:

```sh
cad -usage examples/usage.example.json -pricing examples/pricing.example.json -allow-containment
```

The output contains the `estimate` (per-model cost, observed cost, hourly rate and `pricing_version`) and the `decision`. The prices in `examples/pricing.example.json` are **illustrative placeholders**: replace them with current rates for your region from AWS before relying on the result.

The forecast is flagged as unreliable, and the decision drops to **alert-only**, when:
- the pricing table is older than `-max-pricing-age` (default 30 days) or not yet in effect,
- usage includes a model with no price in the table, or
- the observation window is shorter than `-min-window` (default 15 minutes).

### Build the usage file from CloudWatch

`cad` never calls AWS or touches credentials. Instead, it writes the queries, you fetch the metrics with your own AWS CLI, and `cad` converts the result:

```sh
# 1. Find the models with token metrics (or skip and pass -models a,b directly)
aws cloudwatch list-metrics --namespace AWS/Bedrock --metric-name InputTokenCount --region us-east-1 > list-metrics.json
cad bedrock-queries -list-metrics list-metrics.json > queries.json

# 2. Fetch input/output token sums for the window
aws cloudwatch get-metric-data --metric-data-queries file://queries.json \
  --start-time 2026-11-04T10:00:00Z --end-time 2026-11-04T10:30:00Z --region us-east-1 > results.json

# 3. Convert, using the same region and times
cad bedrock-usage -results results.json -region us-east-1 \
  -start 2026-11-04T10:00:00Z -end 2026-11-04T10:30:00Z > usage.json
```

`usage.json` then goes to `-usage` as above. The AWS identity only needs this read-only policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [{ "Effect": "Allow", "Action": ["cloudwatch:GetMetricData", "cloudwatch:ListMetrics"], "Resource": "*" }]
}
```

The conversion refuses to guess:
- it rejects results whose `StatusCode` isn't `Complete`, because partial data would understate spend;
- it rejects datapoints outside `-start`/`-end`, which catches times that don't match the AWS CLI call;
- it rejects series it didn't label, since each query's `Label` (`cad:<metric>:<model>`) is how it knows which model a series belongs to.

Paginated output with repeated series is summed. One query file covers up to 250 models.

Usage in one region can't be priced with another region's table. Only on-demand token pricing is modelled; provisioned throughput, batch discounts and private pricing are not.

## Price EC2 launches

Cryptojacking costs instance-hours, not tokens. Give the detector a versioned EC2 price table and each finding gets its own forecast from the instances it launched:

```sh
cad detect -file internal/cloudtrail/testdata/attack_cryptojacking_quiet.json \
  -ec2-pricing examples/ec2-pricing.example.json -allow-containment
```

On that fixture the 30 GPU instances across three regions come to $145/hour, $3,480 over 24 hours. As with Bedrock, the prices in `examples/ec2-pricing.example.json` are **illustrative placeholders** to replace with your own on-demand rates.

- Only successful `RunInstances` calls inside the finding are priced; denied launches are not.
- The estimate assumes every launched instance keeps running, so it is a ceiling. Instances that were later stopped still count. Spot, Savings Plans, storage and data transfer aren't modelled, and neither are ECS, Batch or SageMaker launches.
- An instance type or region missing from the table, or a table older than `-max-pricing-age`, makes the decision **alert-only**.
- With `-usage`/`-pricing` as well, the Bedrock and EC2 rates are added together.
