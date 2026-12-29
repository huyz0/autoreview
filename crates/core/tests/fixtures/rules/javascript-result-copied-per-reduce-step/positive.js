function byId(users) {
  return users.reduce((all, user) => ({ ...all, [user.id]: user }), {});
}
