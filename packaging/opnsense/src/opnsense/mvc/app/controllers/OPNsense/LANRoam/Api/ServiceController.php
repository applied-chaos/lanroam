<?php

/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

namespace OPNsense\LANRoam\Api;

use OPNsense\Base\ApiMutableServiceControllerBase;
use OPNsense\Core\Backend;

class ServiceController extends ApiMutableServiceControllerBase
{
    protected static $internalServiceClass = '\OPNsense\LANRoam\General';
    protected static $internalServiceTemplate = 'OPNsense/LANRoam';
    protected static $internalServiceEnabled = 'enabled';
    protected static $internalServiceName = 'lanroam';

    // settings reach lanroam-bridge only as its environment at start
    protected function reconfigureForceRestart()
    {
        return true;
    }

    // the pf anchors are only in the ruleset while the plugin is enabled
    protected function invokeFirewallReload()
    {
        return true;
    }

    public function healthAction()
    {
        return ['response' => trim((new Backend())->configdRun('lanroam health'))];
    }
}
