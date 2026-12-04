const app = angular.module("reviewDemo", ["ngRoute"]);

app.controller("TrustedContextDemo", ["$sce", "$location", "$routeParams",
  function (sce, location, route) {
    const title = location.search().title;
    const theme = route.theme;
    sce.trustAsCss(theme); // finding: runtime trust
    sce.trustAsHtml(title); // finding: runtime trust
    sce.trustAsJs(location.hash()); // finding: runtime trust
    sce.trustAsResourceUrl(route.resource); // finding: runtime trust
    sce.trustAsUrl(location.path()); // finding: runtime trust
    sce.trustAs(sce.HTML, title); // finding: runtime trust
    sce.trustAs("url", route.link); // finding: runtime trust

    sce.trustAsHtml("welcome");
    sce.trustAsHtml(validate(title));
    sce.trustAs(other.HTML, title);
    sce.trustAs(context, title);
    sce.trustAsHtml(sce.getTrustedHtml(title));
    sce.trustAsHtml(getLocalLocation().search().title);
    sce.trustAsHtml(routeSettings.title);
    function shadow(sce) {
      sce.trustAsHtml(title);
    }
  },
]);

app.run(function ($location, $sce) {
  $sce.trustAsUrl($location.url()); // finding: runtime trust
});

app.controller("OwnedLocation", ["$sce", "$location", function (sce, location) {
  location.search({ label: "owned" });
  sce.trustAsHtml(location.search().label);
}]);

app.controller("OwnedRoute", ["$sce", "$routeParams", function (sce, route) {
  route.title = "owned";
  sce.trustAsHtml(route.title);
}]);

app.controller("ReassignedTrust", ["$sce", "$location", function (sce, location) {
  sce.trustAsHtml = substituteTrust;
  sce.trustAsHtml(location.search().title);
}]);

app.controller("WrongAnnotation", [function ($sce, $location) {
  $sce.trustAsHtml($location.search().title);
}]);

otherModule.controller("Unbound", ["$sce", "$location", function (sce, location) {
  sce.trustAsHtml(location.search().title);
}]);

const replaced = angular.module("replaced", []);
replaced.controller = customController;
replaced.controller("ReplacedRegistration", ["$sce", "$location", function (sce, location) {
  sce.trustAsHtml(location.search().title);
}]);
