<?php
namespace SecureQuantumAudit;

defined('ABSPATH') || exit;

final class Inventory {
    public const MAX_OBSERVATIONS = 500;

    private static function observation_table_ready(): bool {
        if ((int) get_option('wpsq_observation_schema', 0) < 2) {
            install_observation_table();
        }
        return (int) get_option('wpsq_observation_schema', 0) >= 2;
    }

    public static function observations(): array {
        if (!get_option('wpsq_monitor', false) || !self::observation_table_ready()) {
            return [];
        }
        global $wpdb;
        $table = $wpdb->prefix . 'wpsq_observed';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- The live observation table is authoritative for badge eligibility.
        return $wpdb->get_results($wpdb->prepare('SELECT origin, source, seen, outcome FROM %i ORDER BY seen DESC, origin ASC', $table), ARRAY_A) ?: [];
    }

    public static function clear(): void {
        if (!self::observation_table_ready()) {
            return;
        }
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Clear only this site's plugin-owned log.
        if ($wpdb->query($wpdb->prepare('DELETE FROM %i', $wpdb->prefix . 'wpsq_observed')) !== false) {
            update_option('wpsq_observations_reset', time(), false);
        }
    }

    public static function outcome_label(string $outcome): string {
        return match ($outcome) {
            'blocked' => __('Blocked by WordPress before sending', 'kembeacon'),
            'response' => __('Response received', 'kembeacon'),
            'failed' => __('Request failed · transport unconfirmed', 'kembeacon'),
            'unconfirmed' => __('No response confirmed', 'kembeacon'),
            default => __('Outcome unknown · recorded by an older version', 'kembeacon'),
        };
    }

    public static function signal_label(string $signal): string {
        return match ($signal) {
            'ML-KEM reference' => __('ML-KEM reference', 'kembeacon'),
            'ML-DSA / SLH-DSA reference' => __('ML-DSA / SLH-DSA reference', 'kembeacon'),
            'Classical public-key crypto reference' => __('Classical public-key crypto reference', 'kembeacon'),
            'Direct network API reference' => __('Direct network API reference', 'kembeacon'),
            default => $signal,
        };
    }

    public static function installed(): array {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
        $plugins = get_plugins();
        foreach (get_mu_plugins() as $file => $plugin) {
            $plugins['mu:' . $file] = $plugin;
        }
        foreach (get_dropins() as $file => $plugin) {
            $plugins['dropin:' . $file] = $plugin;
        }
        return $plugins;
    }

    public static function inspect(string $plugin, float $deadline): array {
        $result = ['origins' => [], 'files' => 0, 'limited' => false, 'signals' => [], 'time' => time()];
        if (str_starts_with($plugin, 'mu:')) {
            $base = WPMU_PLUGIN_DIR;
            $plugin = substr($plugin, 3);
        } elseif (str_starts_with($plugin, 'dropin:')) {
            $base = WP_CONTENT_DIR;
            $plugin = substr($plugin, 7);
        } else {
            $base = WP_PLUGIN_DIR;
        }
        $directory = dirname($plugin);
        $files = [$base . '/' . $plugin];
        if ($directory !== '.') {
            try {
                $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(
                    $base . '/' . $directory, \FilesystemIterator::SKIP_DOTS
                ), \RecursiveIteratorIterator::LEAVES_ONLY, \RecursiveIteratorIterator::CATCH_GET_CHILD);
            } catch (\UnexpectedValueException $exception) {
                $result['limited'] = true;
            }
        }
        $visited = 0;
        foreach ($files as $entry) {
            if (++$visited > 4000 || $result['files'] >= 300 || microtime(true) >= $deadline) {
                $result['limited'] = true;
                break;
            }
            $file = (string) $entry;
            if (is_link($file) || !is_file($file) || !preg_match('/\.(?:php|inc|js|mjs|json)$/i', $file)) {
                continue;
            }
            $source = @file_get_contents($file, false, null, 0, 262145);
            if ($source === false) {
                $result['limited'] = true;
                continue;
            }
            if (strlen($source) > 262144) {
                $result['limited'] = true;
                $source = substr($source, 0, 262144);
            }
            ++$result['files'];
            preg_match_all('~https?://[^/\s<>"\x27`?#\\\\]+~i', str_replace('\/', '/', $source), $urls);
            foreach ($urls[0] as $url) {
                $origin = TLS::origin($url);
                if ($origin && !in_array($origin, $result['origins'], true)) {
                    if (count($result['origins']) >= 40) {
                        $result['limited'] = true;
                        break;
                    }
                    $result['origins'][] = $origin;
                }
            }
            $patterns = [
                'ML-KEM reference' => '/\b(?:ML[-_]?KEM|X25519MLKEM768|SecP(?:256r1MLKEM768|384r1MLKEM1024))\b/i',
                'ML-DSA / SLH-DSA reference' => '/\b(?:ML[-_]?DSA|SLH[-_]?DSA)\b/i',
                'Classical public-key crypto reference' => '/\b(?:OPENSSL_KEYTYPE_(?:RSA|EC|DSA)|RSA|ECDSA|Ed25519|X25519)\b/i',
                'Direct network API reference' => '/\b(?:curl_exec|curl_multi_exec|fsockopen|stream_socket_client|fetch|XMLHttpRequest)\s*\(/i',
            ];
            foreach ($patterns as $label => $pattern) {
                if (preg_match($pattern, $source) && !in_array($label, $result['signals'], true)) {
                    $result['signals'][] = $label;
                }
            }
        }
        sort($result['origins']);
        return $result;
    }

    public static function review(string $plugin): array {
        $scan = get_option('secure_quantum_audit_review_' . md5($plugin), []);
        if (!$scan) {
            $scan = get_transient('wpsq_plugin_' . md5($plugin)) ?: [];
        }
        if (($scan['time'] ?? 0) < time() - 30 * DAY_IN_SECONDS) {
            return [];
        }
        $scan['origins'] = array_values(array_filter($scan['origins'], static fn ($origin) => TLS::origin($origin) === $origin));
        return $scan;
    }

    public static function observe($response, string $context, $transport, array $args, string $url): void {
        if ($context !== 'response' || !empty($args['secure_quantum_probe']) ||
            !get_option('wpsq_monitor', false) || !self::observation_table_ready()) {
            return;
        }
        if (is_wp_error($response)) {
            $outcome = $response->get_error_code() === 'http_request_not_executed' ? 'blocked' : 'failed';
        } else {
            $outcome = wp_remote_retrieve_response_code($response) ? 'response' : 'unconfirmed';
        }

        $source = 'Core or unattributed';
        $root = str_replace('\\', '/', WP_PLUGIN_DIR) . '/';
        $mu_root = str_replace('\\', '/', WPMU_PLUGIN_DIR) . '/';
        $core_updates = str_replace('\\', '/', ABSPATH . WPINC . '/update.php');
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- Use only the caller path to attribute a request; neither the stack nor its arguments are stored.
        foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 40) as $frame) {
            $file = str_replace('\\', '/', $frame['file'] ?? '');
            if ($file === $core_updates) {
                $source = 'WordPress update check';
                break;
            }
            if (str_starts_with($file, $mu_root)) {
                $source = 'Must-use: ' . explode('/', substr($file, strlen($mu_root)))[0];
                break;
            }
            if (str_starts_with($file, $root)) {
                $source = explode('/', substr($file, strlen($root)))[0];
                break;
            }
        }
        $origins = [TLS::origin($url)];
        if (is_array($response) && ($response['http_response'] ?? null) instanceof \WP_HTTP_Requests_Response) {
            $final = $response['http_response']->get_response_object()->url ?? '';
            $origins[] = TLS::origin($final);
        }
        global $wpdb;
        $table = $wpdb->prefix . 'wpsq_observed';
        foreach (array_unique(array_filter($origins)) as $origin) {
            if (strlen($origin) > 300 || strlen($source) > 250) {
                continue;
            }
            $id = hash('sha256', $source . "\n" . $origin . "\n" . $outcome);
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Deduplicate using the current timestamp in the observation table.
            $existing = $wpdb->get_var($wpdb->prepare('SELECT seen FROM %i WHERE id = %s', $table, $id));
            if ($existing && (int) $existing > time() - HOUR_IN_SECONDS) {
                continue;
            }
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- The log capacity check uses the current row count.
            if (!$existing && (int) $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM %i', $table)) >= self::MAX_OBSERVATIONS) {
                continue;
            }
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Store a sanitized observation in this plugin's per-site table.
            $wpdb->replace($table, [
                'id' => $id, 'origin' => $origin, 'source' => $source, 'seen' => time(), 'outcome' => $outcome,
            ], ['%s', '%s', '%s', '%d', '%s']);
        }
    }
}
