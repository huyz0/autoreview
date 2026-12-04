@secure()

// The decorators still belong to the same declaration.
@description('Login material supplied by deployment.')
param databasePassword string

@description('Session material supplied by deployment.')
@sys.secure()
param sessionToken string

@description('Credential bundle supplied by deployment.')
@secure()
param credentialSecret object
