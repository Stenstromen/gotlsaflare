package resource

import (
	"fmt"
	"io"
)

// warnDaneTA writes a concise warning to w explaining RFC 7672 caveats around
// DANE-TA(2) so users are steered toward DANE-EE(3) unless they intentionally
// need trust-anchor pinning.
func warnDaneTA(w io.Writer, withDaneEE bool, selector int) {
	if w == nil {
		return
	}
	fmt.Fprintln(w, "Warning: DANE-TA(2) is discouraged for most setups; DANE-EE(3) is recommended.")
	fmt.Fprintln(w, "  - RFC 7672 requires servers to transmit the full chain including the pinned TA certificate.")
	fmt.Fprintln(w, "  - Revocation (CRL/OCSP) is not reliably checked by SMTP clients, so revoked certificates from the same CA may remain accepted.")
	fmt.Fprintln(w, "  - Name-set validation is stricter and more error-prone than DANE-EE(3) (RFC 7672 sections 2.2.2, 3.2.2, 3.2.3).")
	fmt.Fprintln(w, "  - gotlsaflare hashes the last certificate in the provided chain, which in typical ACME fullchain files is an intermediate CA that may rotate on renewal.")
	if withDaneEE {
		fmt.Fprintln(w, "  - Publishing both DANE-EE(3) and DANE-TA(2) lets clients accept any valid (including revoked) certificate from that CA because only one TLSA record needs to match.")
	}
	if selector == 1 {
		fmt.Fprintln(w, "  - Selector SPKI(1) with DANE-TA(2) can cause interoperability issues because clients cannot reliably reconstruct missing chain data from a bare key.")
	}
}
