function load(source) {
  let loaded = false;
  source.on('end', () => { loaded = true; });
  while (!loaded) {
    // wait
  }
}
