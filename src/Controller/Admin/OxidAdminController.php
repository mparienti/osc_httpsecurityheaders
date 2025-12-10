<?php

namespace OxidSolutionCatalysts\HttpSecurityHeaders\Controller\Admin;

use OxidEsales\Eshop\Application\Controller\Admin\AdminController;
use OxidEsales\Eshop\Core\Registry;
use OxidSolutionCatalysts\HttpSecurityHeaders\Service\HtmlTableGenerator;
use OxidSolutionCatalysts\HttpSecurityHeaders\Service\CssGenerator;

/*
 * A simple wrapper around original httpsecurityheaders script
 */
class OxidAdminController extends AdminController
{
    protected $_sThisTemplate = 'osc_httpsecurityheaders_main.tpl';

    /**
     * @var string|null Cached check result HTML
     */
    protected $_sCheckResult = null;

    /**
     * @var string|null URL that was checked
     */
    protected $_sCheckedUrl = null;

    /**
     * Render template and run check if URL was submitted
     */
    public function render()
    {
        parent::render();

        // Check if a URL was submitted for analysis
        $sUrl = Registry::getRequest()->getRequestParameter('check_url');
        if ($sUrl && filter_var($sUrl, FILTER_VALIDATE_URL)) {
            $this->_sCheckedUrl = $sUrl;
            $this->_sCheckResult = HtmlTableGenerator::generate($sUrl, 'fr');
        }

        return $this->_sThisTemplate;
    }

    /**
     * Get all shop URLs from configuration
     * Returns array with URL as key and translation key as value
     */
    public function getUrls(): array
    {
        $urls = [];
        $config = Registry::getConfig();

        // Main shop URL
        $shopUrl = $config->getConfigParam('sShopURL');
        if ($shopUrl) {
            $urls[$shopUrl] = ['key' => 'OSC_HTTPSEC_SHOP_URL', 'suffix' => ''];
        }

        // SSL Shop URL
        $sslShopUrl = $config->getConfigParam('sSSLShopURL');
        if ($sslShopUrl && $sslShopUrl !== $shopUrl) {
            $urls[$sslShopUrl] = ['key' => 'OSC_HTTPSEC_SSL_SHOP_URL', 'suffix' => ''];
        }

        // Mall shop URL
        $mallUrl = $config->getMallShopUrl(true);
        if ($mallUrl && !isset($urls[$mallUrl])) {
            $urls[$mallUrl] = ['key' => 'OSC_HTTPSEC_MALL_SHOP_URL_SSL', 'suffix' => ''];
        }

        $mallUrlNonSsl = $config->getMallShopUrl(false);
        if ($mallUrlNonSsl && !isset($urls[$mallUrlNonSsl])) {
            $urls[$mallUrlNonSsl] = ['key' => 'OSC_HTTPSEC_MALL_SHOP_URL', 'suffix' => ''];
        }

        // URLs by language
        $oLang = Registry::getLang();
        $aLanguages = $oLang->getLanguageArray(null, true, false);

        foreach ($aLanguages as $oLang) {
            $langId = $oLang->id;
            $langName = $oLang->name;

            $langUrl = $config->getShopUrlByLanguage($langId, true);
            if ($langUrl && !isset($urls[$langUrl])) {
                $urls[$langUrl] = ['key' => 'OSC_HTTPSEC_LANGUAGE_SSL', 'suffix' => ": $langName"];
            }

            $langUrlNonSsl = $config->getShopUrlByLanguage($langId, false);
            if ($langUrlNonSsl && !isset($urls[$langUrlNonSsl])) {
                $urls[$langUrlNonSsl] = ['key' => 'OSC_HTTPSEC_LANGUAGE', 'suffix' => ": $langName"];
            }
        }

        // Language SSL URLs from config
        $aLanguageSSLURLs = $config->getConfigParam('aLanguageSSLURLs');
        if (is_array($aLanguageSSLURLs)) {
            foreach ($aLanguageSSLURLs as $langId => $langUrl) {
                if ($langUrl && !isset($urls[$langUrl])) {
                    $urls[$langUrl] = ['key' => 'OSC_HTTPSEC_LANGUAGE_SSL_URL', 'suffix' => " ($langId)"];
                }
            }
        }

        // Language URLs from config
        $aLanguageURLs = $config->getConfigParam('aLanguageURLs');
        if (is_array($aLanguageURLs)) {
            foreach ($aLanguageURLs as $langId => $langUrl) {
                if ($langUrl && !isset($urls[$langUrl])) {
                    $urls[$langUrl] = ['key' => 'OSC_HTTPSEC_LANGUAGE_URL', 'suffix' => " ($langId)"];
                }
            }
        }

        return $urls;
    }

    /**
     * Get CSS styles for result table
     */
    public function getResultCss(): string
    {
        return CssGenerator::generate();
    }

    /**
     * Get the check result HTML
     */
    public function getCheckResult(): ?string
    {
        return $this->_sCheckResult;
    }

    /**
     * Get the URL that was checked
     */
    public function getCheckedUrl(): ?string
    {
        return $this->_sCheckedUrl;
    }
}
