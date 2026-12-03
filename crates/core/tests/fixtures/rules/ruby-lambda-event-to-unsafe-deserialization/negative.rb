require 'yaml'

def consume_event(event:, context:)
  payload = event.fetch('body')
  YAML.safe_load(payload)
  YAML.load(payload)
  if context.nil?
    return
  end
  payload = Marshal.dump({'status' => 'ok'})
  Marshal.load(payload)
end

def other_method(event:, context:)
  Marshal.load(event['body'])
end
