contract Example {
    function abort() external pure {
        revert("012345678901234567890123456789012");
    }
}
