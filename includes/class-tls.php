<?php
namespace SecureQuantumAudit;

defined('ABSPATH') || exit;

final class TLS {
    public const VERIFIED = 'ML-KEM verified';
    public const CLASSICAL = 'Classical TLS verified — ML-KEM unverified';
    public const NO_GROUP = 'TLS verified — negotiated group unavailable';
    public const NO_TRANSPORT = 'Unverified — compatible cURL transport unavailable';
    public const PROBE_METHOD = 'wp-http-v1';
    private const GROUPS = ['x25519mlkem768', 'secp256r1mlkem768', 'secp384r1mlkem1024', 'mlkem512', 'mlkem768', 'mlkem1024'];

    public static function site_result(string $origin): array {
        $result = get_option('wpsq_site', []);
        return ($result['origin'] ?? '') === $origin ? $result : [];
    }

    public static function destination_result(string $origin): array {
        $result = get_option('secure_quantum_audit_probe_' . md5($origin), []) ?: get_transient('wpsq_tls_' . md5($origin));
        $fresh_from = max(time() - 7 * DAY_IN_SECONDS, (int) get_option('wpsq_observations_reset', 0));
        return ($result['time'] ?? 0) >= $fresh_from ? $result : [];
    }

    public static function fresh_ml_kem(array $result): bool {
        return ($result['method'] ?? '') === self::PROBE_METHOD &&
            ($result['status'] ?? '') === self::VERIFIED &&
            in_array(strtolower($result['group'] ?? ''), self::GROUPS, true) &&
            ($result['time'] ?? 0) >= time() - 7 * DAY_IN_SECONDS;
    }

    public static function origin(string $url): string {
        $parts = wp_parse_url($url);
        $scheme = strtolower($parts['scheme'] ?? '');
        $host = strtolower(rtrim($parts['host'] ?? '', '.'));
        $address = trim($host, '[]');
        if (!in_array($scheme, ['http', 'https'], true) || !$host ||
            (!filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) && !filter_var($address, FILTER_VALIDATE_IP))) {
            return '';
        }
        $port = $parts['port'] ?? ($scheme === 'https' ? 443 : 80);
        return $scheme . '://' . $host . (($scheme === 'https' && $port === 443) || ($scheme === 'http' && $port === 80) ? '' : ':' . $port);
    }

    public static function probe(string $origin): array {
        $result = ['time' => time(), 'method' => self::PROBE_METHOD, 'status' => 'Unverified', 'group' => '', 'chain' => []];
        if (str_starts_with($origin, 'http://')) {
            $result['status'] = 'Plain HTTP';
            return $result;
        }
        $host = wp_parse_url($origin, PHP_URL_HOST);
        $port = wp_parse_url($origin, PHP_URL_PORT) ?? 443;
        if (!str_starts_with($origin, 'https://') || self::origin($origin) !== $origin || !$host ||
            $port !== 443 || !str_contains($host, '.') || filter_var($host, FILTER_VALIDATE_IP)) {
            $result['status'] = 'Unverified — probe requires a public DNS hostname on port 443';
            return $result;
        }
        $url = $origin . '/';
        if ((new \WP_Http())->block_request($url)) {
            $result['status'] = 'Unverified — blocked by WordPress outbound policy';
            return $result;
        }
        $proxy = new \WP_HTTP_Proxy();
        if (($proxy->is_enabled() && $proxy->send_through_proxy($url)) ||
            getenv('https_proxy') || getenv('HTTPS_PROXY') || getenv('all_proxy') || getenv('ALL_PROXY')) {
            $result['status'] = 'Unverified — a proxy prevents verifying the pinned destination';
            return $result;
        }
        if (!\WpOrg\Requests\Transport\Curl::test(['ssl' => true])) {
            $result['status'] = self::NO_TRANSPORT;
            return $result;
        }
        $records = @dns_get_record($host . '.', DNS_A | DNS_AAAA);
        $addresses = array_merge(array_column($records ?: [], 'ip'), array_column($records ?: [], 'ipv6'));
        foreach ($addresses as $address) {
            if (!filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE) ||
                (str_contains($address, ':') && !preg_match('/^[23]/', $address))) {
                $result['status'] = 'Unverified — DNS returned a non-public address';
                return $result;
            }
        }
        if (!$addresses) {
            $result['status'] = 'Unverified — no public DNS address found';
            return $result;
        }

        $address = $addresses[0];
        $peer = str_contains($address, ':') ? '[' . $address . ']' : $address;
        $handle = null;
        $handshake = [];
        $configure = static function ($curl, array $args, string $target) use ($url, $host, $peer, &$handle, &$handshake): void {
            if ($target !== $url || empty($args['secure_quantum_probe'])) {
                return;
            }
            $settings = [
                CURLOPT_RESOLVE => [$host . ':443:' . $peer],
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_CERTINFO => true,
            ];
            if (defined('CURLOPT_DEBUGFUNCTION')) {
                $settings[CURLOPT_VERBOSE] = true;
                $settings[CURLOPT_DEBUGFUNCTION] = static function ($curl, int $type, string $message) use (&$handshake): void {
                    // Only interpret transport-generated TLS metadata. Never store the trace or HTTP headers.
                    if ($type === CURLINFO_TEXT &&
                        preg_match('~\ASSL connection using (TLSv1\.[23])\s*/\s*[A-Z0-9_-]+(?:\s*/\s*([a-z0-9_-]+))?(?=\s*(?:/|$))~i', $message, $parts)) {
                        $handshake = [$parts[1], $parts[2] ?? ''];
                    }
                };
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt_array -- Configure the handle supplied by the WordPress HTTP API hook; WordPress sends the request.
            if (!curl_setopt_array($curl, $settings)) {
                throw new \RuntimeException('Could not configure the pinned TLS request.');
            }
            $handle = $curl;
        };

        $verify = static function ($setting, string $target) use ($url) {
            // Requests applies this option after the cURL hook. Keep verification enabled for this probe.
            return $target === $url && $setting === false ? ABSPATH . WPINC . '/certificates/ca-bundle.crt' : $setting;
        };
        add_filter('https_ssl_verify', $verify, PHP_INT_MAX, 2);
        add_action('http_api_curl', $configure, PHP_INT_MAX, 3);
        try {
            $response = wp_safe_remote_head($url, [
                'timeout' => 4,
                'redirection' => 0,
                'sslverify' => true,
                'user-agent' => 'KemBeacon',
                'secure_quantum_probe' => true,
            ]);
        } catch (\RuntimeException $error) {
            $response = new \WP_Error('secure_quantum_probe_failed');
        } finally {
            remove_action('http_api_curl', $configure, PHP_INT_MAX);
            remove_filter('https_ssl_verify', $verify, PHP_INT_MAX);
        }
        if (is_wp_error($response)) {
            $result['status'] = 'Unverified — HTTPS request or certificate validation failed';
            return $result;
        }
        if (!$handle) {
            $result['status'] = self::NO_TRANSPORT;
            return $result;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_getinfo -- Read certificate and peer information from the completed WordPress request.
        $info = curl_getinfo($handle);
        if (empty($info['http_code']) || ($info['ssl_verify_result'] ?? -1) !== 0 ||
            inet_pton($info['primary_ip'] ?? '') !== inet_pton($address)) {
            $result['status'] = 'Unverified — HTTPS request or certificate validation failed';
            return $result;
        }
        $result['chain'] = self::describe_certificates(array_column($info['certinfo'] ?? [], 'Cert'));
        [$protocol, $group] = $handshake ?: ['', ''];
        $result['group'] = $group;
        if ($protocol === 'TLSv1.3' && in_array(strtolower($group), self::GROUPS, true)) {
            $result['status'] = self::VERIFIED;
        } elseif ($protocol === 'TLSv1.2' || in_array(strtolower($group), ['x25519', 'x448', 'prime256v1', 'secp256r1', 'secp384r1', 'secp521r1', 'ffdhe2048', 'ffdhe3072', 'ffdhe4096'], true)) {
            $result['status'] = self::CLASSICAL;
        } else {
            $result['status'] = self::NO_GROUP;
        }
        return $result;
    }

    private static function describe_certificates(array $certificates): array {
        if (!function_exists('openssl_x509_parse')) {
            return [];
        }
        $chain = [];
        foreach ($certificates as $pem) {
            $cert = openssl_x509_parse($pem);
            if (!$cert) {
                continue;
            }
            $type = $cert['signatureTypeLN'] ?? $cert['signatureTypeSN'] ?? 'Unknown';
            $classification = preg_match('/\b(?:ML-DSA|SLH-DSA)\b/i', $type) ? 'Post-quantum signature' :
                (preg_match('/rsa|ecdsa|ed25519|ed448|dsa/i', $type) ? 'Classical signature' : 'Signature classification unavailable');
            $key = openssl_pkey_get_public($pem);
            $details = $key ? openssl_pkey_get_details($key) : false;
            $key_types = [OPENSSL_KEYTYPE_RSA => 'RSA', OPENSSL_KEYTYPE_DSA => 'DSA', OPENSSL_KEYTYPE_EC => 'EC'];
            $chain[] = [
                'name' => $cert['name'] ?? '',
                'signature' => $type,
                'classification' => $classification,
                'key' => $key_types[$details['type'] ?? -1] ?? 'Unknown',
                'expires' => $cert['validTo_time_t'] ?? 0,
            ];
        }
        return $chain;
    }
}
