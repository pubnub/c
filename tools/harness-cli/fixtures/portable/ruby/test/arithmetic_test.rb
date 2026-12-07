# frozen_string_literal: true

require 'minitest/autorun'
require_relative '../lib/arithmetic'

# Native Minitest smoke test.
class ArithmeticTest < Minitest::Test
  def test_sum
    assert_equal 5, Arithmetic.add(2, 3)
  end
end
