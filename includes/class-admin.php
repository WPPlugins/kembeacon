<?php
namespace SecureQuantumAudit;

defined('ABSPATH') || exit;

final class Admin {
    public static function menu(): void {
        $title = __('KemBeacon', 'kembeacon');
        $hook = add_management_page($title, $title, 'manage_options', 'wpsq', [self::class, 'render']);
        add_action('admin_enqueue_scripts', static function ($page) use ($hook): void {
            if ($page === $hook) {
                wp_enqueue_style('kembeacon', plugins_url('admin.css', AUDIT_FILE), [], AUDIT_VERSION);
                wp_enqueue_script('wpsq-admin', plugins_url('admin.js', AUDIT_FILE), ['wp-i18n'], AUDIT_VERSION, true);
                wp_set_script_translations('wpsq-admin', 'kembeacon');
            }
        });
    }

    public static function inspect(): void {
        if (!current_user_can('manage_options')) {
            wp_send_json_error(null, 403);
        }
        check_ajax_referer('wpsq_inspect');
        if (isset($_POST['origin']) && is_string($_POST['origin'])) {
            if (!self::test_origin(sanitize_text_field(wp_unslash($_POST['origin'])))) {
                wp_send_json_error(null, 400);
            }
            wp_send_json_success();
        }
        $plugin = isset($_POST['plugin']) && is_string($_POST['plugin']) ? sanitize_text_field(wp_unslash($_POST['plugin'])) : '';
        if (!isset(Inventory::installed()[$plugin])) {
            wp_send_json_error(null, 400);
        }
        update_option('secure_quantum_audit_review_' . md5($plugin), Inventory::inspect($plugin, microtime(true) + 2), false);
        wp_send_json_success();
    }

    private static function test_origin(string $origin): bool {
        $candidates = array_filter(Inventory::observations(), static fn ($row) => $row['outcome'] !== 'blocked');
        if (!str_starts_with($origin, 'https://') || !in_array($origin, array_column($candidates, 'origin'), true)) {
            return false;
        }
        update_option('secure_quantum_audit_probe_' . md5($origin), TLS::probe($origin), false);
        return true;
    }

    public static function handle(): void {
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('Access denied.', 'kembeacon'), '', ['response' => 403]);
        }
        check_admin_referer('wpsq_action');
        $task = isset($_POST['task']) && is_string($_POST['task']) ? sanitize_key(wp_unslash($_POST['task'])) : '';
        if ($task === 'site') {
            $origin = TLS::origin(home_url('/'));
            update_option('wpsq_site', TLS::probe($origin) + ['origin' => $origin], false);
        } elseif ($task === 'settings') {
            if (isset($_POST['monitor']) && !get_option('wpsq_monitor', false)) {
                install_observation_table();
            }
            update_option('wpsq_monitor', isset($_POST['monitor']), false);
        } elseif ($task === 'clear') {
            Inventory::clear();
        } elseif ($task === 'outbound') {
            $origin = isset($_POST['origin']) && is_string($_POST['origin']) ? sanitize_text_field(wp_unslash($_POST['origin'])) : '';
            self::test_origin($origin);
        }
        wp_safe_redirect(admin_url('tools.php?page=wpsq'));
        exit;
    }

    private static function form(string $task, string $label, string $origin = ''): void {
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field('wpsq_action', '_wpnonce', false);
        echo '<input type="hidden" name="action" value="wpsq_action"><input type="hidden" name="task" value="' . esc_attr($task) . '">';
        if ($origin !== '') {
            echo '<input type="hidden" name="origin" value="' . esc_attr($origin) . '">';
        }
        submit_button($label, 'secondary', 'submit', false);
        echo '</form>';
    }

    public static function status(array $report): string {
        if (!$report) {
            return __('Unverified — awaiting probe', 'kembeacon');
        }
        $status = match ($report['status']) {
            'Plain HTTP' => __('Plain HTTP', 'kembeacon'),
            TLS::VERIFIED => ($report['method'] ?? '') === TLS::PROBE_METHOD ?
                __('ML-KEM verified', 'kembeacon') :
                __('Earlier probe used a previous method — retest to verify ML-KEM', 'kembeacon'),
            TLS::CLASSICAL => __('Classical TLS verified — ML-KEM unverified', 'kembeacon'),
            TLS::NO_GROUP => __('TLS verified — negotiated group unavailable', 'kembeacon'),
            TLS::NO_TRANSPORT => __('Unverified — compatible cURL transport unavailable', 'kembeacon'),
            'Unverified — probe requires a public DNS hostname on port 443' => __('Unverified — probe requires a public DNS hostname on port 443', 'kembeacon'),
            'Unverified — blocked by WordPress outbound policy' => __('Unverified — blocked by WordPress outbound policy', 'kembeacon'),
            'Unverified — a proxy prevents verifying the pinned destination' => __('Unverified — a proxy prevents verifying the pinned destination', 'kembeacon'),
            'Unverified — DNS returned a non-public address' => __('Unverified — DNS returned a non-public address', 'kembeacon'),
            'Unverified — no public DNS address found' => __('Unverified — no public DNS address found', 'kembeacon'),
            'Unverified — HTTPS request or certificate validation failed' => __('Unverified — HTTPS request or certificate validation failed', 'kembeacon'),
            default => __('Unverified — retest the destination', 'kembeacon'),
        };
        return $status . ($report['group'] ? ' · ' . $report['group'] : '') .
            ' · ' . wp_date('j M Y H:i', $report['time']);
    }

    public static function render(): void {
        $origin = TLS::origin(home_url('/'));
        $site = TLS::site_result($origin);
        ?>
        <div class="wrap">
        <h1><?php esc_html_e('KemBeacon', 'kembeacon'); ?></h1>
        <?php if (has_action('wpsq_report_actions')) :
            do_action('wpsq_report_actions');
        else :
            $checkout = defined('KEMBEACON_PRO_CHECKOUT_URL') ? KEMBEACON_PRO_CHECKOUT_URL :
                (defined('WPSQ_PRO_CHECKOUT_URL') ? WPSQ_PRO_CHECKOUT_URL : ''); ?>
            <p><?php esc_html_e('KemBeacon Pro adds guided fixes and a badge that checks the latest audit evidence.', 'kembeacon'); ?>
                <?php if (esc_url($checkout, ['https'])) : ?><a href="<?php echo esc_url($checkout, ['https']); ?>"><?php esc_html_e('Buy Pro', 'kembeacon'); ?></a><?php endif; ?>
            </p>
        <?php endif; ?>
        <h2><?php esc_html_e('Site certificate and TLS key exchange', 'kembeacon'); ?></h2>
        <p><code><?php echo esc_html($origin); ?></code> · <?php echo esc_html(self::status($site)); ?></p>
        <p><?php esc_html_e('Testing sends an HTTPS HEAD request to the public site or destination you select. The probe uses the WordPress outbound policy and verifies the certificate before reporting a group.', 'kembeacon'); ?></p>
        <?php self::form('site', __('Test site TLS', 'kembeacon')); ?>
        <?php if (!empty($site['chain'])) : ?>
            <div class="sqa-table-wrap" role="region" tabindex="0" aria-label="<?php esc_attr_e('Certificate chain', 'kembeacon'); ?>">
            <table class="widefat striped">
                <thead><tr><th scope="col"><?php esc_html_e('Presented certificate', 'kembeacon'); ?></th><th scope="col"><?php esc_html_e('Signature', 'kembeacon'); ?></th><th scope="col"><?php esc_html_e('Public key', 'kembeacon'); ?></th><th scope="col"><?php esc_html_e('Expiry', 'kembeacon'); ?></th></tr></thead>
                <tbody>
                <?php foreach ($site['chain'] as $index => $cert) : ?>
                    <tr><td><?php echo esc_html(($index === 0 ? __('Leaf · ', 'kembeacon') : '') . $cert['name']); ?></td>
                    <td><?php
                        $classification = match ($cert['classification']) {
                            'Post-quantum signature' => __('Post-quantum signature', 'kembeacon'),
                            'Classical signature' => __('Classical signature', 'kembeacon'),
                            default => __('Signature classification unavailable', 'kembeacon'),
                        };
                        echo esc_html($cert['signature'] . ' · ' . $classification);
                    ?></td>
                    <td><?php echo esc_html($cert['key']); ?></td>
                    <td><?php echo esc_html($cert['expires'] ? wp_date('j M Y', $cert['expires']) : __('Unknown', 'kembeacon')); ?></td></tr>
                <?php endforeach; ?>
                </tbody>
            </table>
            </div>
        <?php endif; ?>
        <p><?php esc_html_e('ML-KEM is a key establishment standard. The certificate table shows the signatures and public keys presented by the server. A server can negotiate ML-KEM and present a classically signed certificate.', 'kembeacon'); ?></p>

        <h2><?php esc_html_e('Installed plugins', 'kembeacon'); ?></h2>
        <p><?php esc_html_e('Source review includes inactive plugins, registered must-use entry files, and recognized drop-ins. Literal URLs and crypto references are leads for review. Comments, documentation, and bundled libraries may appear here.', 'kembeacon'); ?></p>
        <p><button class="button" type="button" id="wpsq-scan-all"><?php esc_html_e('Review all installed plugins', 'kembeacon'); ?></button>
        <span id="wpsq-progress" role="status" data-nonce="<?php echo esc_attr(wp_create_nonce('wpsq_inspect')); ?>"></span></p>
        <div class="sqa-table-wrap" role="region" tabindex="0" aria-label="<?php esc_attr_e('Installed plugin results', 'kembeacon'); ?>">
        <table class="widefat striped">
        <thead><tr><th scope="col"><?php esc_html_e('Plugin', 'kembeacon'); ?></th><th scope="col"><?php esc_html_e('Source review', 'kembeacon'); ?></th><th scope="col"><?php esc_html_e('Crypto and network references', 'kembeacon'); ?></th><th scope="col"><?php esc_html_e('Literal HTTP(S) origins', 'kembeacon'); ?></th><th scope="col"><?php esc_html_e('Action', 'kembeacon'); ?></th></tr></thead>
        <tbody>
        <?php foreach (Inventory::installed() as $file => $plugin) :
            $scan = Inventory::review($file); ?>
            <tr>
            <td><?php echo esc_html($plugin['Name'] . ' ' . $plugin['Version'] .
                (str_starts_with($file, 'mu:') ? __(' · Must-use', 'kembeacon') : (str_starts_with($file, 'dropin:') ? __(' · Drop-in', 'kembeacon') : ''))); ?></td>
            <td><?php
                /* translators: %d: Number of files reviewed for the plugin. */
                $file_count = $scan ? sprintf(_n('%d file', '%d files', $scan['files'], 'kembeacon'), $scan['files']) : '';
                echo esc_html($scan ? $file_count . ' · ' . ($scan['limited'] ? __('Partial · ', 'kembeacon') : '') .
                    wp_date('j M Y H:i', $scan['time']) : __('Awaiting review', 'kembeacon'));
            ?></td>
            <td><?php echo esc_html($scan ? (implode(', ', array_map([Inventory::class, 'signal_label'], $scan['signals'])) ?: __('None found in reviewed source', 'kembeacon')) : '—'); ?></td>
            <td style="overflow-wrap:anywhere"><?php echo esc_html($scan ? (implode(', ', $scan['origins']) ?: __('None found in reviewed source', 'kembeacon')) : '—'); ?></td>
            <td><button class="button wpsq-inspect" type="button" data-plugin="<?php echo esc_attr($file); ?>"><?php esc_html_e('Review', 'kembeacon'); ?></button></td>
            </tr>
        <?php endforeach; ?>
        </tbody></table></div>

        <h2 id="wpsq-outbound"><?php esc_html_e('Observed outbound connections', 'kembeacon'); ?></h2>
        <p><?php esc_html_e('Monitoring records initial and available final origins from the WordPress HTTP API. Check the WordPress request column to distinguish responses, blocked attempts, and unconfirmed requests. Direct cURL, sockets, browser requests, and intermediate redirects are outside this view.', 'kembeacon'); ?></p>
        <p><?php esc_html_e('Plain HTTP has no TLS. HTTPS results come from a separate probe of the destination and cannot identify the group used by the original WordPress request.', 'kembeacon'); ?></p>
        <p><button class="button" type="button" id="wpsq-test-all" disabled><?php esc_html_e('Test all observed HTTPS destinations', 'kembeacon'); ?></button>
        <span id="wpsq-outbound-progress" role="status"></span></p>
        <div class="sqa-table-wrap" role="region" tabindex="0" aria-label="<?php esc_attr_e('Outbound results', 'kembeacon'); ?>">
        <table class="widefat striped">
        <thead><tr><th scope="col"><?php esc_html_e('Origin', 'kembeacon'); ?></th><th scope="col"><?php esc_html_e('Caller', 'kembeacon'); ?></th><th scope="col"><?php esc_html_e('Last seen', 'kembeacon'); ?></th><th scope="col"><?php esc_html_e('WordPress request', 'kembeacon'); ?></th><th scope="col"><?php esc_html_e('Transport finding', 'kembeacon'); ?></th><th scope="col"><?php esc_html_e('Action', 'kembeacon'); ?></th></tr></thead>
        <tbody>
        <?php $rows = Inventory::observations();
        foreach ($rows as $row) :
            $plain = str_starts_with($row['origin'], 'http://');
            $blocked = $row['outcome'] === 'blocked';
            $test = $plain || $blocked ? [] : TLS::destination_result($row['origin']);
            $transport = $blocked ? '—' : self::status($test);
            if ($plain && !$blocked) {
                $transport = $row['outcome'] === 'response' ? __('Plain HTTP — no TLS', 'kembeacon') : __('Plain HTTP URL · transfer unconfirmed', 'kembeacon');
            } ?>
            <tr><td><?php echo esc_html($row['origin']); ?></td><td><?php echo esc_html($row['source']); ?></td>
            <td><?php echo esc_html(wp_date('j M Y H:i', (int) $row['seen'])); ?></td>
            <td><?php echo esc_html(Inventory::outcome_label($row['outcome'])); ?></td>
            <td><?php echo esc_html($transport); ?></td>
            <td><?php if (!$plain && !$blocked) { self::form('outbound', __('Test destination', 'kembeacon'), $row['origin']); } ?></td></tr>
        <?php endforeach;
        if (!$rows) : ?><tr><td colspan="6"><?php esc_html_e('No visible observations. Enable monitoring and exercise your plugins to collect origins.', 'kembeacon'); ?></td></tr><?php endif; ?>
        </tbody></table></div>

        <h2><?php esc_html_e('Monitoring settings', 'kembeacon'); ?></h2>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
            <?php wp_nonce_field('wpsq_action', '_wpnonce', false); ?>
            <input type="hidden" name="action" value="wpsq_action"><input type="hidden" name="task" value="settings">
            <p><label><input name="monitor" type="checkbox" <?php checked((bool) get_option('wpsq_monitor')); ?>> <?php esc_html_e('Record outbound origins locally', 'kembeacon'); ?></label></p>
            <?php submit_button(__('Save settings', 'kembeacon')); ?>
        </form>
        <p><?php
            /* translators: %d: Maximum number of stored outbound observations. */
            echo esc_html(sprintf(__('Monitoring stores up to %d entries grouped by origin, caller, and request outcome. Clear the observations to start a fresh collection.', 'kembeacon'), Inventory::MAX_OBSERVATIONS)); ?></p>
        <?php self::form('clear', __('Clear observations', 'kembeacon')); ?>
        </div>
        <?php
    }
}
