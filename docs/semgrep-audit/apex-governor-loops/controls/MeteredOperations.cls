public class MeteredOperations {
    public static void sendRepeated(List<Messaging.SingleEmailMessage> messages) {
        for (Messaging.SingleEmailMessage message : messages) {
            // audit: positive messaging-send-email
            Messaging.sendEmail(new Messaging.SingleEmailMessage[] {message});
        }
    }

    public static void bulkEmail(List<Messaging.SingleEmailMessage> messages) {
        // audit: clean batched-messaging-send
        Messaging.sendEmail(messages);
    }

    public static void queueRepeated(List<Queueable> jobs) {
        for (Queueable job : jobs) {
            // audit: positive queue-submission-in-caller-transaction
            System.enqueueJob(job);
        }
    }

    public static void scheduleRepeated(Schedulable job, List<String> names) {
        for (String name : names) {
            // audit: positive schedule-repeated
            System.schedule(name, '0 0 0 1 1 ? 2099', job);
        }
    }

    public static void scheduleBatches(Database.Batchable<SObject> job, List<String> names) {
        for (String name : names) {
            // audit: positive batch-schedule-repeated
            System.scheduleBatch(job, name, 5);
        }
    }

    public static void approvals(List<Id> ids) {
        for (Id recordId : ids) {
            // audit: clean request-construction-no-submission
            Approval.ProcessSubmitRequest request = new Approval.ProcessSubmitRequest();
            request.setObjectId(recordId);
            // audit: positive actual-approval-submission
            Approval.process(request);
        }
    }

    private class LocalMessaging {
        void sendEmail(String label) {
            System.debug(label);
        }
    }

    public static void localOwner(List<String> labels) {
        for (String label : labels) {
            LocalMessaging Messaging = new LocalMessaging();
            // audit: clean local-send-method
            Messaging.sendEmail(label);
        }
    }
}
