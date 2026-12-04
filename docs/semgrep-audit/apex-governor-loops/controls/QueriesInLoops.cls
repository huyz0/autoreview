public class QueriesInLoops {
    public static void perRow(List<Account> accounts) {
        for (Account row : accounts) {
            // audit: positive soql-in-loop-body
            List<Contact> related = [SELECT Id FROM Contact WHERE AccountId = :row.Id];
            System.debug(related.size());
        }
    }

    public static void bulkQuery(Set<Id> accountIds) {
        // audit: clean query-before-loop
        List<Contact> related = [SELECT Id FROM Contact WHERE AccountId IN :accountIds];
        for (Contact current : related) {
            System.debug(current.Id);
        }
    }

    public static void queryIterable() {
        // audit: clean outermost-soql-for-iterable
        for (Account row : [SELECT Id FROM Account]) {
            System.debug(row.Id);
        }
    }

    public static void nestedQueryIterable(List<Account> accounts) {
        for (Account row : accounts) {
            // audit: positive nested-soql-for-iterable
            for (Contact related : [SELECT Id FROM Contact WHERE AccountId = :row.Id]) {
                System.debug(related.Id);
            }
        }
    }

    public static void guard(Integer limitCount) {
        Integer checked = 0;
        // audit: positive repeated-while-condition
        while (checked < limitCount && [SELECT COUNT() FROM Account] > checked) {
            checked++;
        }
    }

    public static void forInitializer() {
        // audit: clean for-initializer-executes-once
        for (Integer remaining = [SELECT COUNT() FROM Account]; remaining > 0; remaining--) {
            System.debug(remaining);
        }
    }

    public static void dynamicQueries(List<Id> ids) {
        for (Id recordId : ids) {
            // audit: positive bound-dynamic-soql
            List<SObject> found = Database.query('SELECT Id FROM Contact WHERE Id = :recordId');
            System.debug(found.size());
        }
    }
}
