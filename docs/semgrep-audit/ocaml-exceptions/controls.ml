let aliased operation =
  try operation () with caught ->
    let saved = caught in
    raise saved

let two_aliases operation =
  try operation () with caught ->
    let first = caught in
    let second = first in
    raise second

let directly_caught operation =
  try operation () with caught ->
    raise caught

let fresh_from_handler operation =
  try operation () with _ ->
    let fresh = Invalid_argument "invalid input" in
    raise fresh

let preserve_backtrace operation =
  try operation () with caught ->
    let trace = Printexc.get_raw_backtrace () in
    let saved = caught in
    Printexc.raise_with_backtrace saved trace

let without_handler values =
  List.find (fun value -> value > 0) values

let protected_find values =
  try Some (List.find (fun value -> value > 0) values)
  with Not_found -> None

let unsafe_release lock =
  Mutex.lock lock;
  ignore (List.find (fun value -> value > 0) []);
  Mutex.unlock lock

let protected_release lock =
  Mutex.lock lock;
  Fun.protect
    ~finally:(fun () -> Mutex.unlock lock)
    (fun () -> ignore (List.find (fun value -> value > 0) []))

let unused_alias operation =
  try operation () with caught ->
    let _saved = caught in
    raise caught

let deferred_raise operation =
  try operation () with caught ->
    let saved = caught in
    fun () -> raise saved
