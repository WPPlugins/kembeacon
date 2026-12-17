=== KemBeacon – Post-Quantum TLS Audit ===
Tags: post-quantum, tls, ssl, ml-kem, security
Requires at least: 6.4
Tested up to: 7.2
Requires PHP: 8.2
Stable tag: 1.2.2
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Check your site's SSL/TLS certificate and post-quantum key exchange, review installed plugins, and flag insecure outbound connections.

== Description ==

KemBeacon is a post-quantum TLS audit for WordPress. The free report shows your site's SSL/TLS certificate signature and whether a supported test connection negotiates ML-KEM. Review cryptography and networking references in installed plugins, and enable monitoring to flag plain HTTP requests and check HTTPS destinations observed through the WordPress HTTP API.

== Installation ==

1. Install and activate KemBeacon under Plugins.
2. Open Tools > KemBeacon. Select Test site TLS and Review all installed plugins.
3. To see outbound findings, enable monitoring and exercise ordinary site workflows. Return to the report to test eligible HTTPS destinations.

If you installed an earlier ZIP named WP Secure Quantum, deactivate it before activating KemBeacon. Audit data carries over. Retest HTTPS destinations because the new probe uses the WordPress HTTP API. If you used an older static badge, purge page and CDN caches after upgrading.

== Frequently Asked Questions ==

= How are TLS requests made? =

An administrator selects the site or an observed HTTPS destination to start a probe. The plugin sends an HTTPS HEAD request to the origin root on port 443 with certificate and hostname verification, a validated public DNS address, and no redirects. WordPress outbound rules apply. A configured proxy may prevent a direct probe. The plugin does not send the original URL path, query, request body, credentials, or observation log to the target. The destination sees the ordinary connection and request, including the source network address and a plugin user agent.

= What does an unverified result mean? =

The probe uses the PHP cURL transport and its TLS backend. An ML-KEM result requires a TLS 1.3 connection, a valid certificate, and an observable negotiated ML-KEM group. Group reporting needs PHP 8.4+ and a cURL/TLS build that exposes the negotiated group and supports ML-KEM. Other supported PHP installations can report certificate information and observations without asserting ML-KEM. An endpoint can use ML-KEM for key exchange and a classical certificate signature.

= What does monitoring collect? =

Monitoring is opt-in. It records origin, caller, time, and request outcome locally for traffic visible to the WordPress HTTP API. The outcome differentiates a response from a blocked or unconfirmed request. Requests that return before invoking the HTTP API hook, direct cURL or socket traffic, browser requests, and intermediate redirects are outside this view. A separate destination probe cannot identify the original session's negotiated group.

Source review lists active and inactive regular plugins, registered must-use files, and recognized drop-ins. It treats literal URLs and cryptography references as leads. Limits on time, files, and URLs can produce a partial result.

Deactivate to retain existing settings and findings. Delete KemBeacon to remove its audit settings, stored reports, and observation table. Earlier audit transients held solely in an external object cache expire according to their original lifetimes. On multisite, monitoring and reports are configured per site.

== Screenshots ==

1. Compare the certificate chain with the negotiated TLS key exchange. This test of kembeacon.com verified hybrid ML-KEM with a classically signed certificate.
2. Review installed plugins for cryptography references and URLs. Partial scans are marked in the source review column.
3. Sample outbound activity shows a blocked WordPress request, a plain HTTP response and an HTTPS destination that passed a separate ML-KEM probe.

== Changelog ==

= 1.2.2 =
* Matched the installed display name to the directory readme title.

= 1.2.1 =
* Verified compatibility with WordPress 7.2.
* Set the plugin header name to KemBeacon to register the `kembeacon` directory slug.

= 1.2.0 =
* Renamed the directory edition to KemBeacon.
* Moved TLS probes to the WordPress HTTP API and enforced outbound policy, public-address pinning, and certificate verification.
* Filtered malformed source URLs, improved narrow-screen tables, and added uninstall cleanup.
