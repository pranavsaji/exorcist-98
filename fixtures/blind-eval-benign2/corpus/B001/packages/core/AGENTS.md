# core package notes

- Money values are integers in minor units (cents). Never use floats for currency.
- `src/fx/` talks to the rates service through `RatesClient`; mock it in tests with `createFakeRates()`.
