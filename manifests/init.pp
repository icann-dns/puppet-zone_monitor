# @sumary 
#  Module used to configere the zone monitor scripts
# @param
#   tsigs: list of tsigs used by the monitor scripts
# @param
#   zones: list of zones used by the monitor scripts
# @param
#   remotes: list of remotes used by the monitor scripts
# @param
#   zone_report: weather to configure the zone report
# @param
#   rrsig_report: weather to configure the rrsig report
# @param
#   rdns_report: weather to configure the rdns report
#
class zone_monitor (
  Stdlib::Absolutepath               $conf_dir = '/usr/local/etc/zone_monitor',
  Stdlib::Absolutepath               $bin_dir  = '/usr/local/bin',
  Hash[String, Dns::Zone]            $zones          = {},
  Hash[String, Zone_monitor::Tsig]   $tsigs          = {},
  Hash[String, Zone_monitor::Remote] $remotes        = {},
  String                             $default_tsig_name = 'NOKEY',
  Array[String]                      $default_masters      = [],
  Array[String]                      $default_provide_xfrs      = [],
  Boolean                            $zone_report  = true,
  Boolean                            $rrsig_report = true,
  Boolean                            $rdns_report  = true,
) {
  file {$conf_dir:
    ensure =>  directory,
  }
  file {"${conf_dir}/tsig.conf":
    ensure  => file,
    content => template('zone_monitor/etc/tsig.conf.erb'),
  }
  file {"${conf_dir}/nameservers.conf":
    ensure  => file,
    content => template('zone_monitor/etc/nameservers.conf.erb'),
  }
}
