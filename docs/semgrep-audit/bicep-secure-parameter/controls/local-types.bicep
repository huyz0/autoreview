@secure()
type SecureCredential = string

@secure()
type SecureConnection = {
  user: string
  secret: string
}

type UnsecuredCredential = string

param serviceToken SecureCredential
param connectionSecret SecureConnection
param operatorPassword UnsecuredCredential

@secure()
param backupPassword UnsecuredCredential
