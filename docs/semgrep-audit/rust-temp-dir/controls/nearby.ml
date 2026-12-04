let reopen_by_name () =
  let path = Stdlib.Filename.temp_file "review" ".tmp" in
  (* audit: native ocaml-temporary-file-reopened-by-name *)
  Stdlib.open_out path

let retain_channel () =
  Stdlib.Filename.open_temp_file "review" ".tmp"
