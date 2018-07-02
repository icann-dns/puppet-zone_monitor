type Zone_monitor::Tsig = Struct[{
  data     => String,
  algo     => Optional[Dns::Algo],
  key_name => Optional[String],
}]
