package main

import (
	"slices"

	"gorm.io/gorm"
)

func Checked(db *gorm.DB) error {
	var users []string
	result := db.Find(&users)
	return result.Error
}

func DiscardStandardSliceResult(records []int) {
	slices.Delete(records, 0, 1)
}

func run(db *gorm.DB) {
	var users []User
	db.Find(&users)
}
