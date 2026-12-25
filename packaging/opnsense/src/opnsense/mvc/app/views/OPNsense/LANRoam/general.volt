{#
 # This Source Code Form is subject to the terms of the Mozilla Public
 # License, v. 2.0. If a copy of the MPL was not distributed with this
 # file, You can obtain one at https://mozilla.org/MPL/2.0/.
 #}

<div class="content-box">
    {{ partial("layout_partials/base_form", ['fields': generalForm, 'id': 'frm_general_settings']) }}
</div>
{{ partial('layout_partials/base_apply_button', {'data_endpoint': '/api/lanroam/service/reconfigure', 'data_service_widget': 'lanroam'}) }}

<script>
    $(document).ready(function () {
        mapDataToFormUI({'frm_general_settings': '/api/lanroam/general/get'}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
        });
        $('#reconfigureAct').SimpleActionButton({
            onPreAction: function () {
                const dfObj = $.Deferred();
                saveFormToEndpoint('/api/lanroam/general/set', 'frm_general_settings', function () { dfObj.resolve(); }, true, function () { dfObj.reject(); });
                return dfObj;
            }
        });
        updateServiceControlUI('lanroam');
    });
</script>
