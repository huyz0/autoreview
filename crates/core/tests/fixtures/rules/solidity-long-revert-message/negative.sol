contract Example {
    function abort() external pure {
        revert("01234567890123456789012345678901");
    }
}
