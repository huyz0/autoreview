public class SearchesInLoops {
    public static void perTerm(List<String> terms) {
        for (String term : terms) {
            // audit: positive literal-sosl
            List<List<SObject>> results = [FIND :term IN ALL FIELDS RETURNING Account(Id)];
            System.debug(results.size());
        }
    }

    public static void dynamicSearches(List<String> expressions) {
        for (String searchExpression : expressions) {
            // audit: positive bound-dynamic-sosl-search
            List<List<SObject>> results = Search.query(searchExpression);
            System.debug(results.size());
        }
    }

    public static void once(String term) {
        // audit: clean sosl-once-before-walk
        List<List<SObject>> groups = [FIND :term IN ALL FIELDS RETURNING Account(Id)];
        for (List<SObject> group : groups) {
            System.debug(group.size());
        }
    }

    public static void quotedOnly(List<String> terms) {
        for (String term : terms) {
            // audit: clean string-is-not-a-query-execution
            String example = 'FIND {example} IN ALL FIELDS RETURNING Account(Id)';
            System.debug(example);
        }
    }

    private class SearchFacade {
        List<List<SObject>> query(String input) {
            return new List<List<SObject>>();
        }
    }

    public static void localOwner(List<String> terms) {
        SearchFacade Search = new SearchFacade();
        for (String term : terms) {
            // audit: clean local-query-method
            List<List<SObject>> groups = Search.query(term);
            System.debug(groups.size());
        }
    }
}
