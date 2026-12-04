trigger AccountAuditProbe on Account (after insert) {
    for (Account row : Trigger.new) {
        // audit: positive trigger-dml-shares-transaction
        insert new Contact(LastName = 'Fixture contact', AccountId = row.Id);
    }
}
