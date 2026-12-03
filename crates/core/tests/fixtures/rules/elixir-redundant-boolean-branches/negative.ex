defmodule Sample do
  def visible?(value), do: if(value, do: check(value), else: false)
end
