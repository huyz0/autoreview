function byId(users) {
  return Object.fromEntries(users.map((user) => [user.id, user]));
}

function totals(users) {
  return users.reduce((sum, user) => ({ ...sum, age: sum.age + user.age }), { age: 0 });
}
