import { SOURCES_CHECKED } from "./lib/client";

const SOURCES = {
  nistFips: "https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards",
  nistIr: "https://csrc.nist.gov/pubs/ir/8547/final",
  nsaFaq: "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF",
};

export function WhyNow() {
  return (
    <section className="why" aria-labelledby="why-now">
      <h2 id="why-now">Why now</h2>
      <ul>
        <li>
          <b>The replacements exist.</b> On 13 August 2024 NIST finalized{" "}
          <a href={SOURCES.nistFips}>FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA)</a>. NIST&apos;s advice: &quot;start
          integrating them into their systems immediately, because full integration will take time.&quot;
        </li>
        <li>
          <b>NIST has a retirement schedule.</b> In <a href={SOURCES.nistIr}>NIST IR 8547</a>, RSA, ECDSA, EdDSA, finite-field and
          elliptic-curve Diffie-Hellman are deprecated after 2030 and disallowed after 2035. Federal high-value and high-impact systems
          must adopt post-quantum key establishment by 31 December 2030 and signatures by 31 December 2031.
        </li>
        <li>
          <b>NSA CNSA 2.0 sets earlier dates for national security systems.</b> Per the <a href={SOURCES.nsaFaq}>NSA FAQ</a>, CNSA 2.0
          algorithms are required in all new national security system acquisitions from 1 January 2027, equipment that cannot support them is phased out by 31
          December 2030, and they are mandated by 31 December 2031. NSA also says larger RSA or ECC keys are not a fix: RSA and ECC are
          the algorithms that need to be replaced.
        </li>
      </ul>
      <p className="muted small">
        Sources checked in {SOURCES_CHECKED}. MD5 and SHA-1 are not quantum risks: they are included because they are already broken for
        signatures and certificates.
      </p>
    </section>
  );
}
