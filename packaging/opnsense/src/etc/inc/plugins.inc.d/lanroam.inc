<?php

/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

const LANROAM_PF_ANCHOR = 'lanroam';

function lanroam_enabled()
{
    return (string)(new \OPNsense\LANRoam\General())->enabled == '1';
}

function lanroam_services()
{
    if (!lanroam_enabled()) {
        return [];
    }
    return [[
        'description' => gettext('LANRoam'),
        'configd' => [
            'restart' => ['lanroam restart'],
            'start' => ['lanroam start'],
            'stop' => ['lanroam stop'],
        ],
        'name' => 'lanroam',
        'pidfile' => '/var/run/lanroam.pid',
    ]];
}

function lanroam_firewall($fw)
{
    if (!lanroam_enabled()) {
        return;
    }
    $fw->registerAnchor(LANROAM_PF_ANCHOR, 'rdr');
    $fw->registerAnchor(LANROAM_PF_ANCHOR, 'fw', 0, 'head');
}
