type Zone_monitor::Remote = Struct[{
  address4  => Optional[Stdlib::IP::Address::V4],
  address6  => Optional[Stdlib::IP::Address::V6],
  tsig      => Optional[String],
  tsig_name => Optional[String],
  port      => Optional[Stdlib::Port],
}]
