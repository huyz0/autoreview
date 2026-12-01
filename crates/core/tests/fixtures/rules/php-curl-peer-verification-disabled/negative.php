<?php
curl_setopt($handle, CURLOPT_SSL_VERIFYPEER, true);
curl_setopt($handle, CURLOPT_CONNECTTIMEOUT, 0);
curl_setopt($handle, CURLOPT_SSL_VERIFYPEER, $value);
$client->curl_setopt($handle, CURLOPT_SSL_VERIFYPEER, false);
