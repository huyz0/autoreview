using System;

namespace Audit.Controls;

public static class Epsilon
{
    public static bool NearExpected(double measured, double expected)
    {
        return Math.Abs(measured - expected) <= double.Epsilon; // baseline-epsilon
    }

    public static bool NearExpectedReversed(double measured, double expected)
    {
        return double.Epsilon >= Math.Abs(measured - expected); // baseline-epsilon
    }

    public static bool IsSignificantChange(double previous, double current)
    {
        return double.Epsilon <= Math.Abs(previous - current);
    }

    public static bool NearExpectedInDomain(double measured, double expected)
    {
        const double measurementTolerance = 0.005;
        return Math.Abs(measured - expected) <= measurementTolerance;
    }

    public static bool NearZero(double measured)
    {
        const double baseline = 0.0;
        return Math.Abs(measured - baseline) <= double.Epsilon;
    }

    public static bool IsSmallestPositiveSubnormal(double value)
    {
        return value.Equals(double.Epsilon);
    }
}
