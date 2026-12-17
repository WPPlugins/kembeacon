<?php
namespace SecureQuantumAudit;

defined('WP_UNINSTALL_PLUGIN') || exit;

function remove_site_audit(): void {
    $legacy = 'wp-secure-quantum/wp-secure-quantum.php';
    if (in_array($legacy, get_option('active_plugins', []), true) ||
        (is_multisite() && isset(get_site_option('active_sitewide_plugins', [])[$legacy]))) {
        return;
    }

    global $wpdb;
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Remove this site's plugin-owned audit table during uninstall.
    $wpdb->query($wpdb->prepare('DROP TABLE IF EXISTS %i', $wpdb->prefix . 'wpsq_observed'));
    foreach (['wpsq_site', 'wpsq_monitor', 'wpsq_observation_schema', 'wpsq_observations_reset'] as $option) {
        delete_option($option);
    }

    $prefixes = ['secure_quantum_audit_review_', 'secure_quantum_audit_probe_', '_transient_wpsq_plugin_', '_transient_wpsq_tls_'];
    foreach ($prefixes as $prefix) {
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Enumerate plugin-owned settings and legacy database transients during uninstall.
        $keys = $wpdb->get_col($wpdb->prepare('SELECT option_name FROM %i WHERE option_name LIKE %s', $wpdb->options, $wpdb->esc_like($prefix) . '%'));
        foreach ($keys as $key) {
            if (str_starts_with($key, '_transient_')) {
                delete_transient(substr($key, strlen('_transient_')));
                // Legacy database entries may predate the site's external object cache.
                delete_option($key);
                delete_option('_transient_timeout_' . substr($key, strlen('_transient_')));
            } else {
                delete_option($key);
            }
        }
    }
}

(static function (): void {
    if (!is_multisite()) {
        remove_site_audit();
        return;
    }

    $offset = 0;
    do {
        $sites = get_sites(['fields' => 'ids', 'number' => 100, 'offset' => $offset]);
        foreach ($sites as $site_id) {
            switch_to_blog($site_id);
            try {
                remove_site_audit();
            } finally {
                restore_current_blog();
            }
        }
        $offset += count($sites);
    } while (count($sites) === 100);
})();
