let read_raw channel = Stdlib.input_line channel (* expect normalizeCrlfInput *)

let read_protocol_name channel =
  Stdlib.String.trim (Stdlib.input_line channel)

let read_payload path = Stdlib.open_in path (* expect explicitInputMode *)
let read_bytes path = Stdlib.open_in_bin path
let read_windows_text path = In_channel.open_text path

let write_payload path = Stdlib.open_out path (* expect explicitOutputMode *)
let write_bytes path = Stdlib.open_out_bin path
let write_windows_text path = Out_channel.open_text path

let scratch_file name = Filename.concat "/tmp" name (* expect platformTempDir *)
let absolute_scratch () = Stdlib.open_out_bin "/tmp/service-state" (* expect platformTempDir *)
let chosen_scratch name = Filename.concat (Filename.get_temp_dir_name ()) name
let explain () = print_endline "The diagnostics may mention /tmp"
let unaffected_dir name = Filename.concat "/tmp-cache" name
let relative_tmp name = Filename.concat "tmp" name

let read_trimmed channel =
  let raw = Stdlib.input_line channel in
  Stdlib.String.trim raw

let read_trimmed_optional channel =
  Option.map Stdlib.String.trim (Some (Stdlib.input_line channel))
