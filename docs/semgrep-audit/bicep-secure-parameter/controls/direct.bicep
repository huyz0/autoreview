@description('Database login supplied by deployment.')
param adminPassword string

// This comment cannot decorate the next declaration: @secure()
param accessToken string

@description('The text @secure() is an example.')
param apiSecret object

@description('Region key used only as a label.')
param deploymentRegion string
