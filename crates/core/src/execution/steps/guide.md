# Qedo in short

A model says what a unit of code does, in small steps. One file, 4 spaces of indentation, `#` for comments.

```
model "Connection pool"

const cap = 2
type Result = nothing | gave(id: 1..2) | busy | refused | accepted

var free: list of 1..2 max cap = [1, 2]
var closed: bool = false
var result: Result = nothing

action take:
    if closed:
        result = refused
    elif len(free) == 0:
        result = busy
    else:
        result = gave(id: free[0])
        free = rest(free)

action give(id: 1..2):
    if closed or id in free:
        result = refused
    else:
        free = append(free, id)
        result = accepted

action close:
    if closed:
        result = refused
    else:
        result = accepted
    closed = true
    free = []

expect "a closed pool gives nothing": always not (closed and (some i in 1..2: result == gave(id: i)))
expect "no connection is free twice": always (all i, j in 0..cap - 1: i < j and j < len(free) implies free[i] != free[j])
```

- Declarations: `model`, `const`, `type`, `var`, `def`, `action`, `expect`. Nothing else is allowed here (deadlocks are not looked for): no `actor`, `process`, `channel`, `monitor`, `scenario`, `check`, `use`, `fair`.
- Types: `bool`; a range such as `0..3` (leaving it is an error, so clamp or choose it large enough); `type Name = a | b | c(n: 0..2)`; `set of T`; `list of T max N`; `map K to V` (total, first value `{k: 0 for k in K}`); `T or none`; a record `type R = { a: bool, b: 0..2 }`, made with `R { a: true, b: 0 }`.
- These words can't be names: action actor all always and any as assert assume broadcast case channel check conserved const def elif else enabled eventually expect fail false for from if implies in is let list loop map match me mod model monitor never none not of on or pick possible process receive scenario send set some spawn stop then true type until use var view was when where. So write `nothing` for a result, and `stopped`, `sent`. A name of a value belongs to one type only.
- There are no texts: use names such as `a`, `b` of a type for keys and values.
- Each `var` has one first value. A variable that isn't assigned keeps its value. Lines run in order and see what earlier lines assigned.
- Statements: `x = e`, `x += 1`, `m[k] = v`, `r.a = v`, `let y = e`, `if c:` / `elif c:` / `else:`, `for x in S:`. An expression can be `a if c else b`.
- Operators: `and or not implies`, `== != < <= > >=`, `+ - * /` (whole numbers), `mod`, `in`, `not in`; of sets `|` (all of both), `&` (in both), `-`. No chains such as `a < b < c`. Put `all x in S: …`, `some x in S: …` and `count x in S: …` in parentheses.
- Built in: `len`, `min`, `max`, `first`, `last`, `rest(l)` (without the first), `append(l, x)`, `with(s, x)`, `without(s, x)`, `keys(m)`. A range `a..b` has `b` too; `range(a, b)` is the list without `b`. `rest`, `first` and `last` of an empty list are errors. `l[0]` is the first item; an index outside of the list is an error. A list made by `[x for x in l if x != y]`.
- `def full = len(free) == cap` or `def cost(n: 0..3) = n * 2` names an expression. A `def` can't be observed, only a `var`.
- A rule is `expect "words": always …`. Use no other kind.
- An action can begin with `when P`. Where P is false, the call is not made. Use it only to keep the model small, as in `when len(free) < cap` for a list that the real code lets grow. A call that the real code refuses or ignores gets no `when`: the model says what is seen then.
