#!/usr/local/bin/php
<?php

/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

require_once 'script/load_phalcon.php';

$model = new \OPNsense\LANRoam\General();
$model->join_token = '';
$model->serializeToConfig();
\OPNsense\Core\Config::getInstance()->save();
