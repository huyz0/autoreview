fun f() {
    pstmt.executeQuery()
    jdbc.update("UPDATE account SET balance = :balance " +
        "WHERE id = :id", parameters)
}
