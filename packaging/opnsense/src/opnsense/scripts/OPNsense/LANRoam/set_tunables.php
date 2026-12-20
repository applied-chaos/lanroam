#!/usr/local/bin/php
<?php

/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

require_once 'script/load_phalcon.php';

/* pf must see bridged IP on member ports for DHCP blocking, and pass other EtherTypes, beacons among them */
$want = ['net.link.bridge.pfil_member' => '1', 'net.link.bridge.pfil_onlyip' => '0'];

$model = new \OPNsense\Core\Tunables();
$changed = false;
foreach ($model->item->iterateItems() as $item) {
    $name = (string)$item->tunable;
    if (!isset($want[$name])) {
        continue;
    }
    if ((string)$item->value !== $want[$name]) {
        $item->value = $want[$name];
        $changed = true;
    }
    unset($want[$name]);
}
foreach ($want as $name => $value) {
    $item = $model->item->Add();
    $item->tunable = $name;
    $item->value = $value;
    $item->descr = 'Required by LANRoam';
    $changed = true;
}
if ($changed) {
    $model->serializeToConfig();
    \OPNsense\Core\Config::getInstance()->save();
}
