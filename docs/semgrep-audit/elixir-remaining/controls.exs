defmodule OperatorProvider do
  def ~~~value, do: value
  def left ^^^ right when is_integer(left), do: {left, right}

  def custom(value) do
    ~~~value ^^^ 7
  end
end

defmodule BuiltInUse do
  import Bitwise

  def transform(left, right) when ~~~left < 0 do
    ~~~left ^^^ right
  end

  def replaced(left, right) do
    Bitwise.bxor(Bitwise.bnot(left), right)
  end
end

defmodule Audit.RequestPath do
  @behaviour Elixir.Plug
  def init(opts), do: opts

  def call(%Elixir.Plug.Conn{request_path: path} = conn, _opts) do
    _value = Elixir.String.to_atom(path)
    conn
  end
end

defmodule Audit.ExistingAtom do
  @behaviour Elixir.Plug
  def init(opts), do: opts

  def call(%Elixir.Plug.Conn{request_path: path} = conn, _opts) do
    _value = Elixir.String.to_existing_atom(path)
    conn
  end
end
