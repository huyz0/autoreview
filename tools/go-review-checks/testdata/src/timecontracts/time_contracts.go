package timecontracts

import clock "time"

type instant = clock.Time

//autoreview:compare-time-instants
func sameInstant(left, right instant) bool {
	return left == right // want `This comparison checks the time representation`
}

//autoreview:compare-time-instants
func differentInstant(left, right clock.Time) bool {
	return left != right // want `This comparison checks the time representation`
}

func sameRepresentation(left, right clock.Time) bool {
	return left == right
}

//autoreview:compare-time-instants
func instantControls(left, right clock.Time) bool {
	structuralCallback := func() bool { return left == right }
	return left.Equal(right) || left.UTC() == right.UTC() || structuralCallback()
}

type timestamp clock.Time

//autoreview:compare-time-instants
func otherEquality(left, right timestamp, a, b *clock.Time) bool {
	return left == right || a == b
}

//autoreview:calendar-days
func nextDay(t clock.Time) clock.Time {
	const day = 24 * clock.Hour
	return t.Add(day) // want `Adding a fixed 24 hours per day`
}

//autoreview:calendar-days
func previousTwoDays(t instant) instant {
	return t.Add(-48 * clock.Hour) // want `Adding a fixed 24 hours per day`
}

//autoreview:calendar-days
func actualCalendarDay(t clock.Time) clock.Time {
	return t.AddDate(0, 0, 1)
}

//autoreview:calendar-days
func incidentalDuration(t clock.Time) clock.Time {
	return t.Add(30 * clock.Minute)
}

func elapsedDeadline(t clock.Time) clock.Time {
	return t.Add(24 * clock.Hour)
}
