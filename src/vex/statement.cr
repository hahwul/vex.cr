require "json"
require "./error"
require "./status"
require "./justification"
require "./vulnerability"
require "./component"
require "./time_format"

module Vex
  class Statement
    include JSON::Serializable

    @[JSON::Field(key: "@id", ignore_serialize: id.nil?)]
    property id : String?

    # Spec: the statement version "Defaults to zero, required when
    # incremented"; the schema sets `minimum: 1`. So an explicit 0 means the
    # same as omitting it: it is not emitted (as go-vex's `omitempty` does)
    # and compares equal to `nil`. A negative version is kept and reported
    # by `validate`.
    @[JSON::Field(ignore_serialize: version.nil? || version == 0)]
    property version : Int32?

    @[JSON::Field(ignore_serialize: vulnerability.nil?)]
    property vulnerability : Vulnerability?

    @[JSON::Field(converter: Vex::TimeConverter, ignore_serialize: timestamp.nil?)]
    property timestamp : Time?

    @[JSON::Field(key: "last_updated", converter: Vex::TimeConverter, ignore_serialize: last_updated.nil?)]
    property last_updated : Time?

    @[JSON::Field(ignore_serialize: products.nil?)]
    property products : Array(Product)?

    property status : Status

    @[JSON::Field(key: "status_notes", ignore_serialize: status_notes.nil?)]
    property status_notes : String?

    @[JSON::Field(ignore_serialize: justification.nil?)]
    property justification : Justification?

    @[JSON::Field(key: "impact_statement", ignore_serialize: impact_statement.nil?)]
    property impact_statement : String?

    @[JSON::Field(key: "action_statement", ignore_serialize: action_statement.nil?)]
    property action_statement : String?

    @[JSON::Field(
      key: "action_statement_timestamp",
      converter: Vex::TimeConverter,
      ignore_serialize: action_statement_timestamp.nil?,
    )]
    property action_statement_timestamp : Time?

    @[JSON::Field(ignore_serialize: supplier.nil?)]
    property supplier : String?

    def initialize(
      @status : Status,
      @vulnerability : Vulnerability? = nil,
      @products : Array(Product)? = nil,
      @id : String? = nil,
      @version : Int32? = nil,
      @timestamp : Time? = nil,
      @last_updated : Time? = nil,
      @status_notes : String? = nil,
      @justification : Justification? = nil,
      @impact_statement : String? = nil,
      @action_statement : String? = nil,
      @action_statement_timestamp : Time? = nil,
      @supplier : String? = nil,
    )
    end

    # Parses a standalone statement — the shape that shows up when VEX data is
    # carried by an encapsulating document (in-toto, CSAF, CycloneDX). Like
    # `Document.from_json`, JSON errors surface as `Vex::ParseError` so a
    # malformed payload and an unknown `status` label raise the same type.
    # Pass max_bytes to bound raw input. A limited IO is left open and
    # consumed at most one byte beyond the limit.
    # With strict: true check statement-level constraints after decoding.
    # Inherited products and timestamps are checked at the document level.
    def self.from_json(string_or_io, *, max_bytes : Int32? = nil, strict : Bool = false) : self
      statement = super(Vex.utf8!(string_or_io, max_bytes))
      strict ? statement.validate! : statement
    rescue ex : JSON::ParseException
      raise ParseError.new(ex.message, cause: ex)
    end

    # Returns an array of validation errors. Empty array means the statement
    # is valid per the OpenVEX spec's conditional-field rules.
    def validate : Array(String)
      errors = [] of String

      errors << "version must not be negative" if (version || 0) < 0

      # Spec: `vulnerability` is a required field, and within it `name` is
      # required.
      if (vuln = vulnerability).nil?
        errors << "vulnerability is required"
      else
        vuln.validate.each { |e| errors << "vulnerability: #{e}" }
      end

      # Spec: "Product details MUST include [product_id]" — each product must
      # be identifiable by @id, an entry in `identifiers`, or `hashes`.
      # Subcomponents inherit the same requirement from the Component fields
      # table; an unidentifiable subcomponent conveys no actionable info.
      # Schema: `products` and every `subcomponents` array are `uniqueItems`.
      errors << "products must not contain duplicates" if Vex.duplicates?(products)
      products.try &.each_with_index do |product, pi|
        errors << "products[#{pi}] has no @id, identifiers, or hashes" unless product.identified?
        errors << "products[#{pi}].subcomponents must not contain duplicates" if Vex.duplicates?(product.subcomponents)
        # Subcomponents may nest (spec lists `subcomponents` on Component) —
        # walk the tree so an unidentifiable component at any depth is flagged.
        walk_subcomponents(product, "products[#{pi}]") do |sub, path|
          errors << "#{path} has no @id, identifiers, or hashes" unless sub.identified?
          errors << "#{path}.subcomponents must not contain duplicates" if Vex.duplicates?(sub.subcomponents)
        end
      end

      # As in go-vex, an empty string counts as unset for every conditional
      # field, so `"action_statement": ""` neither satisfies `affected` nor
      # trips the "must not be set" checks.
      just = !justification.nil?
      impact = present?(impact_statement)
      action = present?(action_statement)
      case status
      when Status::NotAffected
        errors << "status 'not_affected' requires justification or impact_statement" unless just || impact
        errors << "action_statement must not be set when status is 'not_affected'" if action
      when Status::Affected
        errors << "status 'affected' requires action_statement" unless action
        errors << "justification must not be set when status is 'affected'" if just
        errors << "impact_statement must not be set when status is 'affected'" if impact
      when Status::Fixed, Status::UnderInvestigation
        # Spec: justification and impact_statement only carry meaning under
        # `not_affected` ("why not affected"), and action_statement only under
        # `affected` ("what to do about it"). Their presence on `fixed` or
        # `under_investigation` is a producer mistake — go-vex rejects the same
        # combinations.
        errors << "justification must not be set when status is '#{status}'" if just
        errors << "impact_statement must not be set when status is '#{status}'" if impact
        errors << "action_statement must not be set when status is '#{status}'" if action
      end

      # An action_statement_timestamp without an action_statement is
      # meaningless — there's nothing for the timestamp to qualify.
      if action_statement_timestamp && !action
        errors << "action_statement_timestamp must not be set without action_statement"
      end

      errors
    end

    # Return this statement or raise with its validation errors.
    def validate! : self
      errors = validate
      raise ValidationError.new(errors, "statement") unless errors.empty?
      self
    end

    def valid? : Bool
      validate.empty?
    end

    # Pre-order walk of a component's subcomponent tree, yielding each
    # descendant with its bracketed path prefix (e.g.
    # `products[0].subcomponents[1].subcomponents[0]`).
    protected def walk_subcomponents(component : Component, prefix : String, &block : Subcomponent, String ->) : Nil
      component.subcomponents.try &.each_with_index do |sub, i|
        path = "#{prefix}.subcomponents[#{i}]"
        block.call(sub, path)
        walk_subcomponents(sub, path, &block)
      end
    end

    private def present?(value : String?) : Bool
      !(value.nil? || value.empty?)
    end

    protected def version_or_zero : Int32
      @version || 0
    end

    def_equals_and_hash @id, version_or_zero, @vulnerability, @timestamp, @last_updated,
      @products, @status, @status_notes, @justification, @impact_statement,
      @action_statement, @action_statement_timestamp, @supplier
  end
end
