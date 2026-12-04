package response

import (
	jsonio "encoding/json"
	"errors"
	"fmt"
	httpapi "net/http"
)

type record struct{ Message string }

func decodeHidesStatus(url string) (record, error) {
	response, err := httpapi.Get(url)
	if err != nil {
		return record{}, err
	}
	defer response.Body.Close()
	var result record
	if err := jsonio.NewDecoder(response.Body).Decode(&result); err != nil { // want `Decoding the success payload can return an error`
		return record{}, err
	}
	if response.StatusCode != httpapi.StatusOK {
		return record{}, fmt.Errorf("unexpected status %d", response.StatusCode)
	}
	return result, nil
}

func decodeHidesCreated(client *httpapi.Client, request *httpapi.Request) (record, error) {
	response, err := client.Do(request)
	if err != nil {
		return record{}, err
	}
	defer response.Body.Close()
	var result record
	if err := jsonio.NewDecoder(response.Body).Decode(&result); err != nil { // want `Decoding the success payload can return an error`
		return record{}, err
	}
	if httpapi.StatusCreated != response.StatusCode {
		return record{}, errors.New("not created")
	}
	return result, nil
}

func statusBeforeDecode(url string) (record, error) {
	response, err := httpapi.Get(url)
	if err != nil {
		return record{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != httpapi.StatusOK {
		return record{}, fmt.Errorf("unexpected status %d", response.StatusCode)
	}
	var result record
	if err := jsonio.NewDecoder(response.Body).Decode(&result); err != nil {
		return record{}, err
	}
	return result, nil
}

func errorBodyDetails(url string) (record, error) {
	response, err := httpapi.Get(url)
	if err != nil {
		return record{}, err
	}
	defer response.Body.Close()
	var result record
	if err := jsonio.NewDecoder(response.Body).Decode(&result); err != nil {
		return record{}, err
	}
	if response.StatusCode != httpapi.StatusOK {
		return record{}, fmt.Errorf("upstream failure: %s", result.Message)
	}
	return result, nil
}

func errorBodyDetailsThroughAlias(url string) (record, error) {
	response, err := httpapi.Get(url)
	if err != nil {
		return record{}, err
	}
	defer response.Body.Close()
	var result record
	details := &result
	if err := jsonio.NewDecoder(response.Body).Decode(&result); err != nil {
		return record{}, err
	}
	if response.StatusCode != httpapi.StatusOK {
		return record{}, fmt.Errorf("upstream failure: %s", details.Message)
	}
	return result, nil
}

func checksDifferentResponse(url string, other *httpapi.Response) (record, error) {
	response, err := httpapi.Get(url)
	if err != nil {
		return record{}, err
	}
	defer response.Body.Close()
	var result record
	if err := jsonio.NewDecoder(response.Body).Decode(&result); err != nil {
		return record{}, err
	}
	if other.StatusCode != httpapi.StatusOK {
		return record{}, errors.New("upstream failure")
	}
	return result, nil
}

func deliberatelyAcceptsAnErrorBody(url string) (record, error) {
	response, err := httpapi.Get(url)
	if err != nil {
		return record{}, err
	}
	defer response.Body.Close()
	var result record
	if err := jsonio.NewDecoder(response.Body).Decode(&result); err != nil {
		return record{}, err
	}
	if response.StatusCode != httpapi.StatusServiceUnavailable {
		return record{}, errors.New("expected an outage response")
	}
	return result, nil
}
