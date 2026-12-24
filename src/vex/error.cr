module Vex
  # Base class for every error this shard raises.
  class Error < Exception
  end

  # A decoded document or statement failed required OpenVEX checks. Inspect errors
  # explicitly for details, which may include fields from the input.
  class ValidationError < Error
    getter errors : Array(String)

    def initialize(@errors : Array(String), subject : String = "document")
      super("OpenVEX #{subject} failed validation (#{@errors.size} errors)")
    end
  end

  # Raised when input cannot be decoded into a VEX type: an unknown `status`
  # or `justification` label, a timestamp that isn't RFC 3339, or JSON that
  # doesn't match the document shape. The underlying stdlib exception is kept
  # as the `cause` when there is one.
  class ParseError < Error
  end

  # :nodoc:
  # Spec "OpenVEX documents are serialized in json-ld structs. File encoding
  # MUST be UTF8." Crystal's JSON parser passes invalid bytes through into
  # strings, which then serialize back out as non-UTF-8 output.
  def self.utf8!(input : String | IO, max_bytes : Int32? = nil) : String
    str = if input.is_a?(IO)
            read_input(input, max_bytes)
          else
            if max_bytes
              raise ArgumentError.new("max_bytes must be non-negative") if max_bytes < 0
              raise ParseError.new("OpenVEX input exceeds #{max_bytes} bytes") if input.bytesize > max_bytes
            end
            input
          end
    raise ParseError.new("input is not valid UTF-8") unless str.valid_encoding?
    str
  end

  # :nodoc:
  def self.read_input(io : IO, max_bytes : Int32?) : String
    return io.gets_to_end unless max_bytes
    raise ArgumentError.new("max_bytes must be non-negative") if max_bytes < 0
    raw = IO::Sized.new(io, max_bytes).gets_to_end
    if raw.bytesize == max_bytes && io.read_byte
      raise ParseError.new("OpenVEX input exceeds #{max_bytes} bytes")
    end
    raw
  end
end
