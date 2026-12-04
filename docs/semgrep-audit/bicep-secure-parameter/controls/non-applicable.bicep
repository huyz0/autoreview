param tokenLifetime int
param isSecretEnabled bool
param tokenClaims array
param deploymentLabel string

@description('Key Vault secret name used as an identifier.')
param keyVaultSecretName string

var documentation = '''
@secure()
param exampleSecret string
'''

output help string = documentation
