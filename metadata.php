<?php

/**
 * Copyright © OXID eSales AG. All rights reserved.
 * See LICENSE file for license details.
 */

/**
 * Metadata version
 */
$sMetadataVersion = '2.1';

/**
 * Module information
 */
$aModule = [
    'id'          => 'osc_httpsecurityheaders',
    'title'       => 'Http Security Headers',
    'description' => 'Check your Server Security',
    'thumbnail'   => 'pictures/logo.png',
    'version'     => '1.0.0',
    'author'      => 'OXID eSales AG',
    'url'         => 'https://github.com/',
    'email'       => 'info@oxid-esales.com',
    'controllers' => [
        'osc_httpsecurityheaders_admin' => \OxidSolutionCatalysts\HttpSecurityHeaders\Controller\Admin\OxidAdminController::class,
    ],
    'templates'   => [
        'osc_httpsecurityheaders_main.tpl' => 'project/http-security-headers/views/smarty/tpl/osc_httpsecurityheaders_main.tpl',
    ],

];
