package crossmool

// Version is the crossmool release this package belongs to.
//
// Go modules are versioned by git tag, but every other crossmool language
// exposes a compile-time version constant, and the interop fixtures need a way
// to stamp the producing version into the exchange file. Keep this in sync with
// the repository tag and with the sibling languages.
const Version = "1.10.0"
