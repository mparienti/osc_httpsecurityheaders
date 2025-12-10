[{include file="headitem.tpl" title="OSC_HTTPSEC_TITLE"|oxmultilangassign}]

<style>
    .httpsec-container {
        padding: 15px;
    }

    .httpsec-title {
        font-size: 18px;
        font-weight: bold;
        margin-bottom: 20px;
        color: #333;
    }

    .httpsec-urls-list {
        margin-bottom: 30px;
    }

    .httpsec-url-item {
        display: flex;
        align-items: center;
        padding: 10px 15px;
        margin-bottom: 8px;
        background: #f9f9f9;
        border: 1px solid #ddd;
        border-radius: 4px;
    }

    .httpsec-url-item:hover {
        background: #f0f0f0;
    }

    .httpsec-url-label {
        flex: 0 0 180px;
        font-weight: bold;
        color: #666;
    }

    .httpsec-url-value {
        flex: 1;
        font-family: monospace;
        word-break: break-all;
    }

    .httpsec-url-btn {
        flex: 0 0 auto;
        margin-left: 15px;
        padding: 6px 16px;
        background: #1976d2;
        color: white;
        border: none;
        border-radius: 4px;
        cursor: pointer;
        font-size: 13px;
        min-width: 120px;
        transition: background 0.2s;
    }

    .httpsec-url-btn:hover {
        background: #1565c0;
    }

    .httpsec-url-btn.active {
        background: #2e7d32;
    }

    .httpsec-url-btn.loading {
        background: #ff9800;
        cursor: wait;
    }

    .httpsec-url-btn .spinner {
        display: none;
        width: 14px;
        height: 14px;
        border: 2px solid #ffffff;
        border-top: 2px solid transparent;
        border-radius: 50%;
        animation: spin 1s linear infinite;
        margin-right: 6px;
        vertical-align: middle;
    }

    .httpsec-url-btn.loading .spinner {
        display: inline-block;
    }

    .httpsec-url-btn.loading .btn-text {
        display: none;
    }

    .httpsec-url-btn.loading .btn-loading-text {
        display: inline;
    }

    .httpsec-url-btn .btn-loading-text {
        display: none;
    }

    @keyframes spin {
        0% { transform: rotate(0deg); }
        100% { transform: rotate(360deg); }
    }

    .httpsec-results {
        margin-top: 30px;
        padding: 20px;
        background: #fff;
        border: 1px solid #ddd;
        border-radius: 4px;
    }

    .httpsec-results-title {
        font-size: 16px;
        font-weight: bold;
        margin-bottom: 15px;
        color: #333;
    }

    .httpsec-checked-url {
        font-family: monospace;
        background: #e3f2fd;
        padding: 8px 12px;
        border-radius: 4px;
        margin-bottom: 20px;
        word-break: break-all;
    }

    .security-checks-table {
        width: 100%;
        border-collapse: collapse;
        background: white;
        box-shadow: 0 1px 3px rgba(0,0,0,0.1);
    }

    .security-checks-table th,
    .security-checks-table td {
        padding: 10px 12px;
        text-align: left;
        border-bottom: 1px solid #e0e0e0;
    }

    .security-checks-table th {
        background: #333;
        color: white;
        font-weight: bold;
    }

    .security-checks-table td:first-child {
        font-weight: bold;
        text-align: center;
        width: 80px;
    }

    .note-0, .note-1 {
        color: white;
    }

    .note-5, .note-4 {
        color: white;
    }

    [{$oView->getResultCss()}]

    .httpsec-no-urls {
        padding: 20px;
        background: #fff3cd;
        border: 1px solid #ffc107;
        border-radius: 4px;
        color: #856404;
    }
</style>

<script type="text/javascript">
function httpsecAnalyze(button, form) {
    button.classList.add('loading');
    button.disabled = true;
    form.submit();
    return false;
}
</script>

<div class="httpsec-container">
    <div class="httpsec-title">[{oxmultilang ident="OSC_HTTPSEC_TITLE"}]</div>

    <p>[{oxmultilang ident="OSC_HTTPSEC_DESCRIPTION"}]</p>

    <div class="httpsec-urls-list">
        [{assign var="aUrls" value=$oView->getUrls()}]
        [{if $aUrls|@count > 0}]
            [{foreach from=$aUrls key=sUrl item=aLabel}]
                <form method="get" action="[{$oViewConf->getSelfLink()}]" class="httpsec-url-item" onsubmit="return httpsecAnalyze(this.querySelector('button'), this);">
                    [{$oViewConf->getHiddenSid()}]
                    <input type="hidden" name="cl" value="osc_httpsecurityheaders_admin">
                    <input type="hidden" name="check_url" value="[{$sUrl}]">
                    <span class="httpsec-url-label">[{oxmultilang ident=$aLabel.key}][{$aLabel.suffix}]</span>
                    <span class="httpsec-url-value">[{$sUrl}]</span>
                    [{if $oView->getCheckedUrl() == $sUrl}]
                        <button type="submit" class="httpsec-url-btn active">
                            <span class="spinner"></span>
                            <span class="btn-text">[{oxmultilang ident="OSC_HTTPSEC_ANALYZED"}]</span>
                            <span class="btn-loading-text">[{oxmultilang ident="OSC_HTTPSEC_ANALYZING"}]</span>
                        </button>
                    [{else}]
                        <button type="submit" class="httpsec-url-btn">
                            <span class="spinner"></span>
                            <span class="btn-text">[{oxmultilang ident="OSC_HTTPSEC_ANALYZE"}]</span>
                            <span class="btn-loading-text">[{oxmultilang ident="OSC_HTTPSEC_ANALYZING"}]</span>
                        </button>
                    [{/if}]
                </form>
            [{/foreach}]
        [{else}]
            <div class="httpsec-no-urls">
                [{oxmultilang ident="OSC_HTTPSEC_NO_URLS"}]
            </div>
        [{/if}]
    </div>

    [{if $oView->getCheckResult()}]
        <div class="httpsec-results">
            <div class="httpsec-results-title">[{oxmultilang ident="OSC_HTTPSEC_RESULTS_TITLE"}]</div>
            <div class="httpsec-checked-url">
                [{oxmultilang ident="OSC_HTTPSEC_ANALYZED_URL"}]: <strong>[{$oView->getCheckedUrl()}]</strong>
            </div>
            [{$oView->getCheckResult()}]
        </div>
    [{/if}]
</div>

[{include file="bottomnaviitem.tpl"}]
[{include file="bottomitem.tpl"}]
