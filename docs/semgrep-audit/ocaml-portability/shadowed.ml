module Filename = struct
  let concat first second = first ^ ":" ^ second
end

let open_in key = "internal:" ^ key
let open_out key = "external:" ^ key
let input_line message = "line " ^ message
let other_reader () = open_in "input"
let other_writer () = open_out "output"
let other_line () = input_line "meaningful"
let other_join name = Filename.concat "/tmp" name
