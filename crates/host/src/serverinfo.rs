// SPDX-License-Identifier: Apache-2.0
//! /serverinfo - the capability document Moonlight/Artemis read before pairing
//! and after. Field names are pinned to the capture documented by starfire
//! (docs/protocol/03-serverinfo-and-negotiation.md).

use crate::config::Config;

pub fn render(config: &Config, paired: bool) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<root status_code=\"200\">\n\
  <hostname>{hostname}</hostname>\n\
  <appversion>{app_version}</appversion>\n\
  <GfeVersion>{gfe_version}</GfeVersion>\n\
  <uniqueid>{unique_id}</uniqueid>\n\
  <HttpsPort>{https_port}</HttpsPort>\n\
  <ExternalPort>{http_port}</ExternalPort>\n\
  <MaxLumaPixelsHEVC>1869449984</MaxLumaPixelsHEVC>\n\
  <mac>00:00:00:00:00:00</mac>\n\
  <LocalIP>{local_ip}</LocalIP>\n\
  <ServerCodecModeSupport>1573633</ServerCodecModeSupport>\n\
  <PairStatus>{pair_status}</PairStatus>\n\
  <currentgame>0</currentgame>\n\
  <state>IDLE</state>\n\
  <VideoCodec>HEVC</VideoCodec>\n\
</root>\n",
        hostname = escape(&config.host_name),
        app_version = escape(&config.app_version),
        gfe_version = escape(&config.gfe_version),
        unique_id = escape(&config.server_unique_id),
        https_port = config.https_port,
        http_port = config.http_port,
        local_ip = escape(&config.local_ip),
        pair_status = if paired { 1 } else { 0 },
    )
}

fn escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
