# Investor demo

The founder’s fictional export contains five October invoices. Two settled subscriptions, for $800 and $550, meet the investor’s criteria. The signed calculation gives their total as **$1,350**. Open [the walkthrough](https://attest.sparrowsystems.co/#demo) to see the two views.

[Download the signed calculation](signed-calculation.json) or inspect the [Python calculation](calculation.py) and [fictional input](invoices.csv). A real investor can verify the signed script and its output without receiving the input rows. This example publishes the input so you can also check the arithmetic yourself.

From the root of this repository, run the verifier against the published measurement for this release.

```sh
cargo run --locked -p attest-cli -- verify examples/investor-demo/signed-calculation.json --pcrs measurements/72eb16f655b2df776abf875a860b9214c56e9385.pcrs.json
```
