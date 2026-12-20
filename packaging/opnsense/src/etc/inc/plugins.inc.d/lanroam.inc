<?php

/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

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

/* lanroam-bridge loads both anchors: Device VXLAN redirects, then DHCP blocks and passes for its own ports. */
function lanroam_firewall($fw)
{
    if (!lanroam_enabled()) {
        return;
    }
    $fw->registerAnchor('lanroam', 'rdr');
    $fw->registerAnchor('lanroam', 'fw', 0, 'head');
}
