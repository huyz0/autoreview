def consume_event(context:, event:)
  payload = event.fetch('body')
  Marshal.restore(payload)
end
