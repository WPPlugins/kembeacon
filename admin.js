(() => {
    const { __, _n, sprintf } = wp.i18n;
    const pluginProgress = document.querySelector('#wpsq-progress');
    const outboundProgress = document.querySelector('#wpsq-outbound-progress');
    const scanAll = document.querySelector('#wpsq-scan-all');
    const testAll = document.querySelector('#wpsq-test-all');
    const rows = [...document.querySelectorAll('.wpsq-inspect')];
    const plugins = rows.map(button => button.dataset.plugin);
    const origins = [...new Set([...document.querySelectorAll('input[name="origin"]')].map(input => input.value))];
    if (!pluginProgress || !outboundProgress || !scanAll || !testAll) return;

    scanAll.disabled = plugins.length === 0;
    testAll.disabled = origins.length === 0;

    async function run(targets, field, progress, progressMessage) {
        for (const button of [...rows, scanAll, testAll]) button.disabled = true;
        let failed = 0;
        for (const [index, target] of targets.entries()) {
            progress.textContent = sprintf(progressMessage, index + 1, targets.length);
            try {
                const response = await fetch(window.ajaxurl, {
                    method: 'POST',
                    body: new URLSearchParams({
                        action: 'wpsq_inspect',
                        _ajax_nonce: pluginProgress.dataset.nonce,
                        [field]: target,
                    }),
                });
                if (!response.ok || !(await response.json()).success) failed++;
            } catch {
                failed++;
            }
        }
        if (failed) {
            /* translators: %d: Number of failed requests. */
            progress.textContent = sprintf(_n('%d request failed. Reload to see saved results, or retry.',
                '%d requests failed. Reload to see saved results, or retry.', failed, 'kembeacon'), failed);
            for (const button of rows) button.disabled = false;
            scanAll.disabled = plugins.length === 0;
            testAll.disabled = origins.length === 0;
            return;
        }
        window.location.reload();
    }

    /* translators: %1$d: Current plugin. %2$d: Total plugins. */
    const pluginMessage = __('Reviewing plugin %1$d of %2$d…', 'kembeacon');
    /* translators: %1$d: Current destination. %2$d: Total destinations. */
    const destinationMessage = __('Testing destination %1$d of %2$d…', 'kembeacon');
    scanAll.addEventListener('click', () => run(plugins, 'plugin', pluginProgress, pluginMessage));
    testAll.addEventListener('click', () => run(origins, 'origin', outboundProgress, destinationMessage));
    for (const button of rows) {
        button.addEventListener('click', () => run([button.dataset.plugin], 'plugin', pluginProgress, pluginMessage));
    }
})();
