<?php
/**
 * Plugin Name: KemBeacon – Post-Quantum TLS Audit
 * Description: Check your site's SSL/TLS certificate and post-quantum key exchange, review installed plugins, and flag insecure outbound connections.
 * Version: 1.2.2
 * Requires at least: 6.4
 * Requires PHP: 8.2
 * Text Domain: kembeacon
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 */

namespace SecureQuantumAudit;

defined('ABSPATH') || exit;

function legacy_active(): bool {
    $legacy = 'wp-secure-quantum/wp-secure-quantum.php';
    return in_array($legacy, get_option('active_plugins', []), true) ||
        (is_multisite() && isset(get_site_option('active_sitewide_plugins', [])[$legacy]));
}

function show_migration_notice(): void {
    if (current_user_can('activate_plugins')) {
        echo '<div class="notice notice-warning"><p>';
        esc_html_e('Deactivate the previous WP Secure Quantum plugin to start KemBeacon. Your audit data will carry over.', 'kembeacon');
        echo '</p></div>';
    }
}

if (legacy_active()) {
    add_action('admin_notices', __NAMESPACE__ . '\show_migration_notice');
    add_action('network_admin_notices', __NAMESPACE__ . '\show_migration_notice');
    return;
}

const AUDIT_VERSION = '1.2.2';
const AUDIT_FILE = __FILE__;

require_once __DIR__ . '/includes/class-tls.php';
require_once __DIR__ . '/includes/class-inventory.php';
require_once __DIR__ . '/includes/class-admin.php';

function install_observation_table(): void {
    global $wpdb;
    require_once ABSPATH . 'wp-admin/includes/upgrade.php';
    $table = $wpdb->prefix . 'wpsq_observed';
    $charset = $wpdb->get_charset_collate();
    dbDelta("CREATE TABLE {$table} (
        id char(64) NOT NULL,
        origin varchar(300) NOT NULL,
        source varchar(250) NOT NULL,
        seen bigint unsigned NOT NULL,
        outcome varchar(16) NOT NULL DEFAULT 'legacy',
        PRIMARY KEY  (id)
    ) {$charset};");
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Verify this plugin's schema immediately after dbDelta.
    if (in_array('outcome', $wpdb->get_col($wpdb->prepare('SHOW COLUMNS FROM %i', $table)), true)) {
        update_option('wpsq_observation_schema', 2, false);
    }
}

register_activation_hook(__FILE__, __NAMESPACE__ . '\install_observation_table');
add_action('http_api_debug', [Inventory::class, 'observe'], 10, 5);
add_action('admin_menu', [Admin::class, 'menu']);
add_action('admin_post_wpsq_action', [Admin::class, 'handle']);
add_action('wp_ajax_wpsq_inspect', [Admin::class, 'inspect']);
add_action('init', static function (): void {
    // Keep existing Shortcode blocks quiet when the badge add-on is inactive.
    add_shortcode('kembeacon_badge', '__return_empty_string');
    add_shortcode('wp_secure_quantum_badge', '__return_empty_string');
}, 5);
