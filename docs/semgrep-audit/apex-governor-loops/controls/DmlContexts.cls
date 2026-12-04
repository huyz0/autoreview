public class DmlContexts {
    public static void repeatedNative(List<Account> accounts) {
        for (Account row : accounts) {
            // audit: positive native-dml
            update row;
        }
    }

    public static void repeatedDatabase(List<Account> accounts) {
        Integer i = 0;
        while (i < accounts.size()) {
            // audit: positive database-dml-overload
            Database.update(accounts[i], false);
            i++;
        }
    }

    public static void batched(List<Account> accounts) {
        List<Account> updates = new List<Account>();
        for (Account row : accounts) {
            row.Description = 'statically staged';
            updates.add(row);
        }
        // audit: clean operation-after-loop
        Database.update(updates, false);
    }

    public static void singleRun(List<Account> accounts) {
        for (Integer i = 0; i < 1 && i < accounts.size(); i++) {
            // audit: clean fixed-at-most-one
            update accounts[i];
        }
        for (Account row : accounts) {
            // audit: clean exits-immediately-after-operation
            update row;
            break;
        }
    }

    public static void nested(List<Account> accounts) {
        for (Account row : accounts) {
            for (Integer i = 0; i < 1; i++) {
                // audit: positive enclosing-loop-still-repeats
                update row;
            }
        }
    }

    public static void fixedThree(List<Account> accounts) {
        for (Integer i = 0; i < 3 && i < accounts.size(); i++) {
            // audit: positive repeated-known-count
            update accounts[i];
        }
    }
}
